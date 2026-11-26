"""Durable Live Execution Trace Writer (OT-02, D-15).

Writes an append-only, cryptographic JSONL execution trace for each assessment run,
enforcing secret redaction, size capping with metadata preservation, and SHA-256 integrity verification.
"""

from __future__ import annotations

from datetime import UTC, datetime
import hashlib
import json
from pathlib import Path
import re
from typing import Any

SECRET_KEYS = frozenset({
    "api_key",
    "token",
    "password",
    "secret",
    "authorization",
    "auth",
    "cookie",
    "session",
    "jwt",
    "private_key",
    "access_token",
})

SECRET_PATTERNS = [
    re.compile(r"(?i)(bearer\s+)[a-zA-Z0-9_\-\.]{10,}", re.IGNORECASE),
    re.compile(r"(?i)(api[_-]?key[\s:=]+)[a-zA-Z0-9_\-\.]{10,}", re.IGNORECASE),
    re.compile(r"(?i)(password[\s:=]+)[^\s,;&]{4,}", re.IGNORECASE),
]


def redact_secrets(data: Any) -> Any:
    """Recursively redacts credentials and sensitive authorization tokens."""
    if isinstance(data, dict):
        redacted = {}
        for k, v in data.items():
            k_lower = str(k).lower()
            if any(secret_term in k_lower for secret_term in SECRET_KEYS):
                redacted[k] = "[REDACTED]"
            else:
                redacted[k] = redact_secrets(v)
        return redacted
    if isinstance(data, list):
        return [redact_secrets(item) for item in data]
    if isinstance(data, str):
        cleaned = data
        for pattern in SECRET_PATTERNS:
            cleaned = pattern.sub(r"\1[REDACTED]", cleaned)
        return cleaned
    return data


class TraceWriter:
    """Append-only, durable JSONL trace writer with bounding and SHA-256 integrity."""

    def __init__(
        self,
        base_dir: str | Path,
        assessment_id: str,
        max_bytes: int = 5 * 1024 * 1024,  # 5 MB cap (OT-02)
    ) -> None:
        self.base_dir = Path(base_dir)
        self.assessment_id = assessment_id
        self.max_bytes = max_bytes
        self.trace_dir = self.base_dir / assessment_id
        self.trace_path = self.trace_dir / "trace.jsonl"
        self._seq = 0
        self._sha256 = hashlib.sha256()

        self.trace_dir.mkdir(parents=True, exist_ok=True)
        # If file already exists, initialize seq count and hash
        if self.trace_path.exists():
            with open(self.trace_path, "rb") as f:
                content = f.read()
                self._sha256.update(content)
                lines = [line for line in content.splitlines() if line.strip()]
                self._seq = len(lines)

    @property
    def current_seq(self) -> int:
        return self._seq

    def append_event(
        self,
        event_type: str,
        payload: dict[str, Any] | None = None,
        *,
        node: str | None = None,
        mode: str = "live",
        severity: str = "info",
        evidence_id: str | None = None,
        seq: int | None = None,
        ts: str | None = None,
    ) -> dict[str, Any]:
        """Appends a single redacted event envelope to trace.jsonl (OT-01, OT-02)."""
        if seq is not None:
            self._seq = seq
        else:
            self._seq += 1

        ts_str = ts or datetime.now(UTC).isoformat()
        clean_payload = redact_secrets(payload or {})

        # Envelope matching OT-01 schema v2
        envelope: dict[str, Any] = {
            "seq": self._seq,
            "ts": ts_str,
            "run_id": self.assessment_id,
            "mode": mode,
            "node": node,
            "type": event_type,
            "severity": severity,
            "payload": clean_payload,
            "evidence_id": evidence_id,
        }

        # Size-cap enforcement: if file approaches max_bytes, truncate large payloads first
        current_size = self.trace_path.stat().st_size if self.trace_path.exists() else 0
        if current_size >= self.max_bytes:
            self._compact_trace()

        raw_line = (json.dumps(envelope, default=str) + "\n").encode("utf-8")
        with open(self.trace_path, "ab") as f:
            f.write(raw_line)
            f.flush()

        self._sha256.update(raw_line)
        return envelope

    def _compact_trace(self) -> None:
        """Truncates old voluminous tool outputs while strictly preserving all event metadata."""
        if not self.trace_path.exists():
            return

        with open(self.trace_path, "r", encoding="utf-8") as f:
            lines = f.readlines()

        compacted_lines: list[str] = []
        for line in lines:
            line_str = line.strip()
            if not line_str:
                continue
            try:
                evt = json.loads(line_str)
                p = evt.get("payload", {})
                if isinstance(p, dict):
                    # Truncate large tool output bodies
                    for key in ("stdout", "body", "raw_output", "extracted_results"):
                        if key in p and isinstance(p[key], str) and len(p[key]) > 200:
                            p[key] = p[key][:200] + "... [TRUNCATED_FOR_TRACE_SIZE_CAP]"
                compacted_lines.append(json.dumps(evt, default=str) + "\n")
            except Exception:
                compacted_lines.append(line)

        # Atomic rewrite
        tmp_path = self.trace_path.with_suffix(".tmp")
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.writelines(compacted_lines)
        tmp_path.replace(self.trace_path)

        # Recompute hash
        self._sha256 = hashlib.sha256()
        with open(self.trace_path, "rb") as f:
            self._sha256.update(f.read())

    def get_sha256(self) -> str:
        """Returns the current cryptographic SHA-256 of the trace file."""
        if not self.trace_path.exists():
            return hashlib.sha256().hexdigest()
        with open(self.trace_path, "rb") as f:
            return hashlib.sha256(f.read()).hexdigest()

    def finalize(self) -> tuple[Path, str]:
        """Flushes and finalizes trace, returning the path and SHA-256 digest."""
        digest = self.get_sha256()
        return self.trace_path, digest

