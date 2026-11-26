"""Cryptographic Evidence Vault for ARGUS.

Provides secure, append-only disk storage for raw tool outputs with SHA-256
tamper-detection and sensitive secret redaction.
"""

import hashlib
import json
import re
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from core.evidence.redactor import SecretRedactor
from packages.contracts.findings import EvidenceArtifact

# Whitelist safe identifier syntax to block directory traversal attacks
SAFE_ID_REGEX = re.compile(r"^[a-zA-Z0-9_\-]+$")

# Spec 08 Section 4: M1 Resource Constraints & Disk Quota (10 MB per artifact)
MAX_ARTIFACT_SIZE_BYTES: int = 10 * 1024 * 1024
TRUNCATION_WARNING: str = (
    "\n\n[TRUNCATED: Exceeded 10MB artifact limit. Scanner output truncated.]\n"
)


class EvidenceVault:
    """Manages raw evidence file persistence, cryptographic hashing, and integrity checks."""

    def __init__(self, base_dir: Path | str) -> None:
        self.base_dir = Path(base_dir).resolve()
        self._redactor = SecretRedactor()

    def _validate_id(self, identifier: str, param_name: str) -> None:
        """Guards against directory traversal by verifying identifier characters."""
        if not identifier or not SAFE_ID_REGEX.match(identifier):
            raise ValueError(
                f"Invalid {param_name} '{identifier}': Potential path traversal detected."
            )

    def store_artifact(
        self,
        assessment_id: str,
        tool_name: str,
        raw_content: str,
        cmd: str,
        tool_version: str = "1.0.0",
        content_type: str = "text/plain",
        metadata: dict[str, Any] | None = None,
    ) -> EvidenceArtifact:
        """Redacts secrets, writes raw output to disk, and logs cryptographic metadata."""
        self._validate_id(assessment_id, "assessment_id")

        # 1. Redact secrets
        redacted_content, was_redacted = self._redactor.redact(raw_content)

        # 2. Enforce 10 MB artifact quota (Spec 08 Section 4)
        encoded_bytes = redacted_content.encode("utf-8")
        is_truncated = False
        original_size = len(encoded_bytes)
        meta = dict(metadata or {})

        if original_size > MAX_ARTIFACT_SIZE_BYTES:
            is_truncated = True
            # Slice to max bytes cleanly
            truncated_bytes = encoded_bytes[:MAX_ARTIFACT_SIZE_BYTES]
            # Decode ignoring incomplete trailing multibyte character, then append warning
            redacted_content = (
                truncated_bytes.decode("utf-8", errors="ignore") + TRUNCATION_WARNING
            )
            meta["truncated"] = True
            meta["original_size_bytes"] = original_size
            encoded_bytes = redacted_content.encode("utf-8")

        # 3. Compute SHA-256 hash of the final persisted artifact
        sha256_hash = hashlib.sha256(encoded_bytes).hexdigest()

        artifact_dir = self.base_dir / assessment_id
        artifact_dir.mkdir(parents=True, exist_ok=True)
        metadata_file = artifact_dir / "metadata.jsonl"

        # Deduplication: if an identical artifact was already persisted for this assessment, reuse it
        if metadata_file.exists() and metadata_file.stat().st_size > 0:
            with open(metadata_file, encoding="utf-8") as f:
                for line in f:
                    clean = line.strip()
                    if not clean:
                        continue
                    try:
                        data = json.loads(clean)
                        if (
                            data.get("sha256") == sha256_hash
                            and data.get("tool_name") == tool_name
                            and (not cmd or data.get("command_executed") == cmd)
                        ):
                            existing_file = Path(data.get("file_path", ""))
                            if existing_file.exists():
                                return EvidenceArtifact.model_validate(data)
                    except Exception:
                        continue

        # 3b. Form unique evidence ID and destination paths
        now = datetime.now(UTC)
        time_part = now.strftime("%Y%m%d%H%M%S")
        evidence_id = f"ev-{time_part}-{sha256_hash[:8]}"

        file_path = artifact_dir / f"{evidence_id}.raw"

        # 4. Write payload to disk
        file_path.write_text(redacted_content, encoding="utf-8")

        # 5. Compute cryptographic chain link (Merkle audit ledger)
        prev_hash = "0" * 64
        if metadata_file.exists() and metadata_file.stat().st_size > 0:
            with open(metadata_file, "rb") as f:
                lines = [line.strip() for line in f if line.strip()]
                if lines:
                    prev_hash = hashlib.sha256(lines[-1]).hexdigest()

        # 6. Build immutable EvidenceArtifact record
        artifact = EvidenceArtifact(
            evidence_id=evidence_id,
            assessment_id=assessment_id,
            tool_name=tool_name,
            tool_version=tool_version,
            command_executed=cmd,
            sha256=sha256_hash,
            file_path=str(file_path),
            captured_at=now,
            content_type=content_type,
            redacted=was_redacted,
            prev_hash=prev_hash,
            metadata=meta,
        )

        # 7. Append to metadata.jsonl
        with open(metadata_file, "a", encoding="utf-8") as f:
            f.write(artifact.model_dump_json() + "\n")

        return artifact

    def read_artifact_content(self, assessment_id: str, evidence_id: str) -> str | None:
        """Reads raw content of an artifact from disk."""
        self._validate_id(assessment_id, "assessment_id")
        self._validate_id(evidence_id, "evidence_id")

        file_path = self.base_dir / assessment_id / f"{evidence_id}.raw"
        if not file_path.exists():
            return None

        return file_path.read_text(encoding="utf-8")

    def get_artifact(self, assessment_id: str, evidence_id: str) -> EvidenceArtifact | None:
        """Retrieves an EvidenceArtifact from the assessment's metadata log."""
        self._validate_id(assessment_id, "assessment_id")
        self._validate_id(evidence_id, "evidence_id")

        metadata_file = self.base_dir / assessment_id / "metadata.jsonl"
        if not metadata_file.exists():
            return None

        with open(metadata_file, encoding="utf-8") as f:
            for line in f:
                clean = line.strip()
                if not clean:
                    continue
                data = json.loads(clean)
                if data.get("evidence_id") == evidence_id:
                    return EvidenceArtifact.model_validate(data)

        return None

    def find_artifact_by_cmd_or_action(
        self,
        assessment_id: str,
        tool_name: str,
        cmd: str,
        action_id: str | None = None,
    ) -> EvidenceArtifact | None:
        """Finds a previously stored artifact for the exact same command (Item 3).

        Evidence is only reused when the recorded command matches byte-for-byte.
        Matching on ``action_id`` alone is unsafe: planners may reuse identifiers
        across iterations, which would silently substitute the output of a
        different command (and hide a tool execution that never happened).
        ``action_id`` is accepted only as a tie-breaker when no command string is
        available.
        """
        self._validate_id(assessment_id, "assessment_id")
        metadata_file = self.base_dir / assessment_id / "metadata.jsonl"
        if not metadata_file.exists():
            return None

        command_match: EvidenceArtifact | None = None
        action_match: EvidenceArtifact | None = None

        with open(metadata_file, encoding="utf-8") as f:
            for line in f:
                clean = line.strip()
                if not clean:
                    continue
                try:
                    data = json.loads(clean)
                    if data.get("tool_name") != tool_name:
                        continue
                    meta = data.get("metadata") or {}
                    if int(meta.get("retcode", 0)) != 0:
                        continue
                    if cmd:
                        if data.get("command_executed") == cmd:
                            # Keep the most recent exact match.
                            command_match = EvidenceArtifact.model_validate(data)
                        continue
                    if action_id and meta.get("action_id") == action_id:
                        action_match = EvidenceArtifact.model_validate(data)
                except Exception:
                    continue

        if command_match is not None:
            return command_match
        if not cmd:
            return action_match
        return None

    def verify_integrity(self, assessment_id: str, evidence_id: str) -> tuple[bool, str]:
        """Validates that on-disk raw file matches the recorded cryptographic digest."""
        artifact = self.get_artifact(assessment_id, evidence_id)
        if artifact is None:
            return False, f"Evidence record '{evidence_id}' not found in metadata"

        content = self.read_artifact_content(assessment_id, evidence_id)
        if content is None:
            return False, f"Raw file for '{evidence_id}' missing on disk"

        current_digest = hashlib.sha256(content.encode("utf-8")).hexdigest()
        if current_digest == artifact.sha256:
            return (
                True,
                f"Cryptographic integrity verified: SHA-256 digest matched ({current_digest})",
            )

        return False, (
            f"Integrity violation (mismatch) detected for '{evidence_id}': "
            f"expected SHA-256 {artifact.sha256}, calculated {current_digest}."
        )

    def verify_chain_integrity(self, assessment_id: str) -> tuple[bool, str, int]:
        """Validates the entire evidence log hash chain (tamper-evident audit ledger).

        Guarantees that no artifacts were deleted, inserted, or reordered.

        Returns:
            tuple of (is_valid, detail_message, verified_artifact_count)
        """
        self._validate_id(assessment_id, "assessment_id")
        metadata_file = self.base_dir / assessment_id / "metadata.jsonl"
        if not metadata_file.exists():
            return True, "No evidence artifacts recorded yet", 0

        expected_prev_hash = "0" * 64
        count = 0
        with open(metadata_file, encoding="utf-8") as f:
            for line_no, line in enumerate(f, start=1):
                clean = line.strip()
                if not clean:
                    continue
                count += 1
                try:
                    data = json.loads(clean)
                    artifact = EvidenceArtifact.model_validate(data)
                except Exception as exc:
                    return False, f"Line {line_no} malformed JSON or invalid schema: {exc}", count

                # 1. Verify individual file content against its recorded sha256
                is_valid, msg = self.verify_integrity(assessment_id, artifact.evidence_id)
                if not is_valid:
                    return (
                        False,
                        f"Artifact {artifact.evidence_id} failed content verification: {msg}",
                        count,
                    )

                # 2. Verify blockchain/hash-chain continuity
                if artifact.prev_hash != expected_prev_hash:
                    return (
                        False,
                        f"Chain continuity broken at line {line_no} ({artifact.evidence_id}): "
                        f"expected prev_hash {expected_prev_hash[:16]}..., got {artifact.prev_hash[:16]}...",
                        count,
                    )

                # Next line's expected prev_hash is the SHA-256 of the current raw line
                expected_prev_hash = hashlib.sha256(clean.encode("utf-8")).hexdigest()

        return True, f"Cryptographic evidence chain verified ({count} artifacts, Merkle-linked)", count
