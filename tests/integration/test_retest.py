"""Integration tests for Finding Retest Flow (RP-05)."""

from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import MagicMock
import httpx
from fastapi.testclient import TestClient

from apps.api.database import Database
from apps.api.main import create_app
from packages.contracts.findings import (
    ConfidenceLevel,
    Finding,
    FindingVerification,
    LayerStatus,
    SeverityLevel,
    VerificationLayer,
)


def test_retest_patched_target_marks_remediated(tmp_path: Path):
    """Retesting a patched target returns REMEDIATED and updates finding confidence (RP-05)."""
    db_path = tmp_path / "argus.db"
    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    app = create_app(
        database_path=db_path,
        artifacts_dir=artifacts_dir,
        simulation_default=False,
    )
    client = TestClient(app)
    db: Database = app.state.db

    assessment_id = "asm-retest-01"
    scope_yaml = """schema_version: '1.0'
assessment_id: asm-retest-01
targets:
  allowed_hosts: ["192.168.100.5"]
ports:
  allowed_ports: [8080]
actions:
  allowed_categories: ["verification_replay"]
"""
    db.create(
        assessment_id=assessment_id,
        name="Retest Test",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "autonomous_pentest"},
        scope={"assessment_id": assessment_id},
        scope_raw=scope_yaml,
        simulation=False,
        max_iterations=10,
        status="SUCCESS",
    )

    finding = Finding(
        finding_id="find-retest-001",
        assessment_id=assessment_id,
        title="Path Traversal in Apache",
        description="Path traversal flaw in /icons/",
        severity=SeverityLevel.HIGH,
        confidence=ConfidenceLevel.CONFIRMED,
        affected_asset="192.168.100.5",
        affected_service="http",
        verification_method="nuclei",
        reproduction_steps='curl -sS -i -X GET "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd"',
        impact="File disclosure",
        remediation="Upgrade Apache",
        evidence_ids=["ev-orig-101"],
        retest_command='curl -sS -i -X GET "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd"',
        verification=FindingVerification(
            integrity=VerificationLayer(layer="integrity", status=LayerStatus.PASSED, method="sha256"),
            validity=VerificationLayer(layer="validity", status=LayerStatus.PASSED, method="claim_validator"),
            exploitability=VerificationLayer(layer="exploitability", status=LayerStatus.PASSED, method="reproducer"),
        ),
        created_at=datetime.now(UTC),
    )
    db.save_finding(assessment_id, finding.model_dump(mode="json"))

    # Mock httpx responses: 404 Not Found indicates the vulnerability has been patched/remediated
    mock_resp_404 = httpx.Response(status_code=404, text="Not Found", request=httpx.Request("GET", "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd"))
    mock_client = MagicMock(spec=httpx.Client)
    mock_client.request.return_value = mock_resp_404
    mock_client.get.return_value = mock_resp_404

    from unittest.mock import patch
    with patch("core.findings.reproducer.httpx.Client", return_value=mock_client):
        resp = client.post(f"/api/v1/assessments/{assessment_id}/findings/find-retest-001/retest")

    assert resp.status_code == 200
    data = resp.json()
    assert data["result"] == "REMEDIATED"
    assert data["finding_id"] == "find-retest-001"
    assert "remediation verified" in data["reason"].lower()

    # Verify finding confidence was updated in the database
    updated_findings = db.get_findings(assessment_id)
    assert len(updated_findings) == 1
    assert updated_findings[0]["confidence"] == "REMEDIATED"


def test_retest_vulnerable_target_remains_vulnerable(tmp_path: Path):
    """Retesting an unpatched target returns STILL_VULNERABLE and keeps CONFIRMED (RP-05)."""
    db_path = tmp_path / "argus.db"
    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    app = create_app(
        database_path=db_path,
        artifacts_dir=artifacts_dir,
        simulation_default=False,
    )
    client = TestClient(app)
    db: Database = app.state.db

    assessment_id = "asm-retest-02"
    scope_yaml = """schema_version: '1.0'
assessment_id: asm-retest-02
targets:
  allowed_hosts: ["192.168.100.5"]
ports:
  allowed_ports: [8080]
actions:
  allowed_categories: ["verification_replay"]
"""
    db.create(
        assessment_id=assessment_id,
        name="Retest Test Still Vulnerable",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "autonomous_pentest"},
        scope={"assessment_id": assessment_id},
        scope_raw=scope_yaml,
        simulation=False,
        max_iterations=10,
        status="SUCCESS",
    )

    finding = Finding(
        finding_id="find-retest-002",
        assessment_id=assessment_id,
        title="Path Traversal in Apache",
        description="Path traversal flaw in /icons/",
        severity=SeverityLevel.HIGH,
        confidence=ConfidenceLevel.CONFIRMED,
        affected_asset="192.168.100.5",
        affected_service="http",
        verification_method="nuclei",
        reproduction_steps='curl -sS -i -X GET "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd"',
        impact="File disclosure",
        remediation="Upgrade Apache",
        evidence_ids=["ev-orig-102"],
        retest_command='curl -sS -i -X GET "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd"',
        verification=FindingVerification(
            integrity=VerificationLayer(layer="integrity", status=LayerStatus.PASSED, method="sha256"),
            validity=VerificationLayer(layer="validity", status=LayerStatus.PASSED, method="claim_validator"),
            exploitability=VerificationLayer(layer="exploitability", status=LayerStatus.PASSED, method="reproducer"),
        ),
        created_at=datetime.now(UTC),
    )
    db.save_finding(assessment_id, finding.model_dump(mode="json"))

    # Mock httpx responses: 200 with root:x:0:0:root indicating flaw is STILL reproducible
    mock_resp_vuln = httpx.Response(status_code=200, text="root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon", request=httpx.Request("GET", "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd"))
    mock_resp_neg = httpx.Response(status_code=404, text="Not Found", request=httpx.Request("GET", "http://192.168.100.5:8080/nonexistent"))
    mock_client = MagicMock(spec=httpx.Client)
    mock_client.request.return_value = mock_resp_vuln
    mock_client.get.return_value = mock_resp_neg

    from unittest.mock import patch
    with patch("core.findings.reproducer.httpx.Client", return_value=mock_client):
        resp = client.post(f"/api/v1/assessments/{assessment_id}/findings/find-retest-002/retest")

    assert resp.status_code == 200
    data = resp.json()
    assert data["result"] == "STILL_VULNERABLE"
    assert data["finding_id"] == "find-retest-002"

    # Finding remains CONFIRMED
    updated_findings = db.get_findings(assessment_id)
    assert len(updated_findings) == 1
    assert updated_findings[0]["confidence"] == "CONFIRMED"

