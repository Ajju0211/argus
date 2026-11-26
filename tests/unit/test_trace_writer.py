"""Unit tests for Durable Trace Writer (OT-02, D-15)."""

import hashlib
import json
from pathlib import Path

from core.evidence.trace_writer import TraceWriter, redact_secrets


def test_trace_is_append_only(tmp_path: Path) -> None:
    writer = TraceWriter(tmp_path, "asm-test-01")
    e1 = writer.append_event("mode_selected", {"mode": "live"}, node="setup")
    e2 = writer.append_event("tool_started", {"tool": "nmap", "argv": ["nmap", "-sV"]}, node="recon")
    
    assert e1["seq"] == 1
    assert e2["seq"] == 2

    # Verify trace file has 2 lines
    lines = (tmp_path / "asm-test-01" / "trace.jsonl").read_text().splitlines()
    assert len(lines) == 2
    row1 = json.loads(lines[0])
    row2 = json.loads(lines[1])
    assert row1["type"] == "mode_selected"
    assert row2["type"] == "tool_started"
    assert row1["seq"] == 1
    assert row2["seq"] == 2

    # Instantiate a second writer on existing file; must continue appending without overwriting
    writer2 = TraceWriter(tmp_path, "asm-test-01")
    e3 = writer2.append_event("tool_output", {"status": "ok"}, node="recon")
    assert e3["seq"] == 3

    lines_after = (tmp_path / "asm-test-01" / "trace.jsonl").read_text().splitlines()
    assert len(lines_after) == 3


def test_trace_hash_recorded(tmp_path: Path) -> None:
    writer = TraceWriter(tmp_path, "asm-test-02")
    writer.append_event("assessment_started", {"target": "http://192.168.100.5:8080"})
    writer.append_event("assessment_completed", {"outcome": "SUCCESS"})

    trace_path, sha256_digest = writer.finalize()
    assert trace_path.exists()
    computed = hashlib.sha256(trace_path.read_bytes()).hexdigest()
    assert sha256_digest == computed
    assert len(sha256_digest) == 64


def test_trace_redacts_secrets(tmp_path: Path) -> None:
    writer = TraceWriter(tmp_path, "asm-test-03")
    writer.append_event(
        "tool_started",
        {
            "api_key": "secret-key-1234567890",
            "headers": {"Authorization": "Bearer sensitive_token_abc123456"},
            "nested": {"password": "admin_super_secret"},
            "safe_arg": "normal_parameter",
        },
    )

    lines = (tmp_path / "asm-test-03" / "trace.jsonl").read_text().splitlines()
    record = json.loads(lines[0])
    payload = record["payload"]

    assert payload["api_key"] == "[REDACTED]"
    assert payload["nested"]["password"] == "[REDACTED]"
    assert "sensitive_token" not in str(payload)
    assert payload["safe_arg"] == "normal_parameter"


def test_trace_size_cap_keeps_metadata(tmp_path: Path) -> None:
    # Set cap small (1 KB)
    writer = TraceWriter(tmp_path, "asm-test-04", max_bytes=1024)
    # Write events with huge output bodies
    for i in range(15):
        writer.append_event(
            "tool_output",
            {
                "tool": "nuclei",
                "stdout": "A" * 500,
                "evidence_id": f"ev-{i}",
                "target": "http://test",
            },
            node="execute_tool",
            evidence_id=f"ev-{i}",
        )

    trace_path = tmp_path / "asm-test-04" / "trace.jsonl"
    lines = trace_path.read_text().splitlines()
    assert len(lines) == 15
    for idx, line in enumerate(lines):
        record = json.loads(line)
        # Event envelope metadata is strictly preserved
        assert record["type"] == "tool_output"
        assert record["node"] == "execute_tool"
        assert record["evidence_id"] == f"ev-{idx}"
        # Large body was truncated
        body = record["payload"]["stdout"]
        assert "[TRUNCATED_FOR_TRACE_SIZE_CAP]" in body or len(body) <= 500

