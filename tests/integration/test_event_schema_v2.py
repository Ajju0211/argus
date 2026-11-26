"""Integration test suite for Event Schema v2 & Observability (OT-01)."""

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from apps.api.database import Database
from apps.api.main import create_app
from core.evidence.evidence_vault import EvidenceVault
from packages.contracts.scope import normalize_scope


@pytest.fixture
def test_client(tmp_path: Path) -> Any:
    db_path = tmp_path / "test.db"
    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)
    app = create_app(database_path=db_path, artifacts_dir=artifacts_dir)
    db = app.state.db
    with TestClient(app) as client:
        yield client, db, artifacts_dir


def test_monotonic_seq_and_standard_envelope(test_client: Any) -> None:
    client, db, _ = test_client
    assessment_id = "asm-evt-seq-01"

    # Pre-create assessment in DB
    db.create(
        assessment_id=assessment_id,
        name="Test Monotonic Sequence",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "find_cve"},
        scope={"targets": ["192.168.100.5"]},
        scope_raw="targets: [192.168.100.5]",
        simulation=False,
        max_iterations=10,
        execution_mode="live",
    )

    # Append sequential events
    event_types = [
        ("mode_selected", {"mode": "live"}, "info"),
        ("preflight", {"status": "READY"}, "info"),
        ("scope_validated", {"target": "http://192.168.100.5:8080"}, "info"),
        ("action_proposed", {"tool_name": "nmap"}, "info"),
        ("tool_started", {"tool": "nmap", "argv": ["nmap", "-sV"]}, "info"),
        ("tool_output", {"observations": 1}, "info"),
        ("verification_layer", {"layer": "integrity", "status": "PASSED"}, "info"),
        ("finding_confirmed", {"title": "Apache CVE"}, "warning"),
        ("completion_check", {"is_completed": True}, "info"),
        ("assessment_completed", {"outcome": "SUCCESS"}, "info"),
    ]

    for ev_type, payload, sev in event_types:
        db.append_event(
            assessment_id,
            ev_type,
            node="test_node",
            data=payload,
            severity=sev,
            mode="live",
        )

    # Query events
    events = db.get_events(assessment_id)
    assert len(events) == len(event_types)

    # Verify monotonic sequence and standard envelope
    for idx, ev in enumerate(events, start=1):
        assert ev["seq"] == idx
        assert ev["run_id"] == assessment_id
        assert ev["mode"] == "live"
        assert ev["node"] == "test_node"
        assert ev["type"] == event_types[idx - 1][0]
        assert ev["severity"] == event_types[idx - 1][2]
        assert "ts" in ev
        assert "payload" in ev
        assert isinstance(ev["payload"], dict)


def test_events_stream_and_trace_endpoint(test_client: Any) -> None:
    client, db, artifacts_dir = test_client
    assessment_id = "asm-stream-02"

    db.create(
        assessment_id=assessment_id,
        name="Test Trace Download",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "find_cve"},
        scope={"targets": ["192.168.100.5"]},
        scope_raw="targets: [192.168.100.5]",
        simulation=False,
        max_iterations=10,
        execution_mode="live",
    )

    db.append_event(assessment_id, "mode_selected", data={"mode": "live"})
    db.append_event(assessment_id, "tool_started", data={"tool": "nuclei"})
    db.append_event(assessment_id, "assessment_completed", data={"status": "COMPLETED"})

    # Test GET /api/v1/assessments/{id}/trace
    resp = client.get(f"/api/v1/assessments/{assessment_id}/trace")
    assert resp.status_code == 200
    assert "application/x-ndjson" in resp.headers.get("content-type", "")

    lines = [json.loads(line) for line in resp.text.splitlines() if line.strip()]
    assert len(lines) == 3
    assert lines[0]["type"] == "mode_selected"
    assert lines[1]["type"] == "tool_started"
    assert lines[2]["type"] == "assessment_completed"
