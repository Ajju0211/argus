"""Integration tests for API Findings v2 (RP-04)."""

from datetime import UTC, datetime
from pathlib import Path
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


def test_api_findings_returns_cvss_source_and_retest(tmp_path: Path):
    """GET /api/v1/assessments/{id}/findings returns CVSS, source, retest_command, and verification."""
    db_path = tmp_path / "argus.db"
    artifacts_dir = tmp_path / "artifacts"
    artifacts_dir.mkdir(parents=True, exist_ok=True)

    app = create_app(
        database_path=db_path,
        artifacts_dir=artifacts_dir,
        simulation_default=False,
    )
    client = TestClient(app)

    db: AssessmentDatabase = app.state.db

    assessment_id = "asm-api-findings-01"
    db.create(
        assessment_id=assessment_id,
        name="API Findings Test",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "autonomous_pentest"},
        scope={"assessment_id": assessment_id},
        scope_raw="schema_version: '1.0'\nassessment_id: asm-api-findings-01\n",
        simulation=False,
        max_iterations=10,
        status="SUCCESS",
    )

    finding = Finding(
        finding_id="find-v2-001",
        assessment_id=assessment_id,
        title="Verified Path Traversal",
        description="Path traversal flaw in test service",
        severity=SeverityLevel.HIGH,
        confidence=ConfidenceLevel.CONFIRMED,
        affected_asset="192.168.100.5",
        affected_service="http",
        verification_method="Automated probe verification via nuclei",
        reproduction_steps='curl -sS -i -X GET "http://192.168.100.5:8080/etc/passwd"',
        impact="Arbitrary file disclosure",
        remediation="Upgrade service",
        evidence_ids=["ev-test-101"],
        cvss_score=7.5,
        cvss_vector="CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
        cvss_source="TEMPLATE",
        retest_command='curl -sS -i -X GET "http://192.168.100.5:8080/etc/passwd"',
        remediation_detail={
            "cwe_id": "CWE-22",
            "title": "Sanitize Path Traversal",
            "fix_steps": ["Normalize paths", "Upgrade service"],
            "effort": "MEDIUM",
            "source": "CATALOG",
        },
        verification=FindingVerification(
            integrity=VerificationLayer(layer="integrity", status=LayerStatus.PASSED, method="sha256"),
            validity=VerificationLayer(layer="validity", status=LayerStatus.PASSED, method="claim_validator"),
            exploitability=VerificationLayer(layer="exploitability", status=LayerStatus.PASSED, method="reproducer"),
        ),
        created_at=datetime.now(UTC),
    )

    db.save_finding(assessment_id, finding.model_dump(mode="json"))

    resp = client.get(f"/api/v1/assessments/{assessment_id}/findings")
    assert resp.status_code == 200
    data = resp.json()
    assert len(data) == 1
    f = data[0]

    assert f["finding_id"] == "find-v2-001"
    assert f["cvss_score"] == 7.5
    assert f["cvss_vector"] == "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"
    assert f["cvss_source"] == "TEMPLATE"
    assert f["retest_command"] == 'curl -sS -i -X GET "http://192.168.100.5:8080/etc/passwd"'
    assert f["remediation_detail"]["cwe_id"] == "CWE-22"
    assert f["verification"]["exploitability"]["status"] == "PASSED"
