"""False-Positive Rejection Test Suite (FV-06).

Validates 10 essential false-positive rejection and downgrade scenarios:
1. Catch-all 200 (SPA) with a fake root:x:0:0: string in a script -> reject.
2. Tampered evidence file -> integrity reject.
3. Reproduced response differs from detector's output -> reject.
4. ZAP passive alert only -> VALIDATED max.
5. Directory listing marker on a normal index page -> reject.
6. SQL error string in a generic 500 page -> reject.
7. Missing header claim where the header is actually present -> reject.
8. Default credentials claim with no session marker -> reject.
9. Reproduction blocked by scope -> UNVERIFIABLE, not CONFIRMED.
10. Simulation finding -> SIMULATED_UNVERIFIED.
"""

from pathlib import Path
from unittest.mock import MagicMock
import pytest

from core.evidence.evidence_vault import EvidenceVault
from core.findings.claim_validators import validate_claim
from core.findings.reproducer import FindingReproducer
from engine.graph import AssessmentOrchestrator, create_initial_state
from packages.contracts.findings import ConfidenceLevel, LayerStatus
from packages.contracts.scope import normalize_scope


@pytest.fixture
def auth_scope():
    return normalize_scope({
        "assessment_id": "asm-fp-test",
        "targets": {"allowed_hosts": ["192.168.100.5"]},
        "ports": {"allowed_ports": [8080]},
        "actions": {"allowed_categories": ["network_recon", "active_template_check", "web_crawl"]},
    })


# 1. Catch-all 200 (SPA) with fake root:x:0:0: string in script
def test_case_01_catchall_spa_with_fake_marker_rejected() -> None:
    req = {"url": "http://target:8080/icons/../../etc/passwd"}
    resp = {
        "status_code": 200,
        "body": "<html><head><script id=\"__NEXT_DATA__\">var x = 'root:x:0:0:root:/root:/bin/bash';</script></head><body>App</body></html>",
        "headers": {"content-type": "text/html"},
    }
    res = validate_claim("path_traversal", req, resp)
    assert res.valid is False
    assert res.status == LayerStatus.FAILED
    assert "SPA container" in res.reason


# 2. Tampered evidence file -> integrity reject
def test_case_02_tampered_evidence_file_rejected(auth_scope, tmp_path: Path) -> None:
    vault = EvidenceVault(tmp_path / "vault")
    art = vault.store_artifact(
        assessment_id="asm-fp-test",
        tool_name="nuclei",
        raw_content="root:x:0:0:root:/root:/bin/bash\n",
        cmd="nuclei",
    )
    Path(art.file_path).write_text("TAMPERED FILE")

    orchestrator = AssessmentOrchestrator(scope=auth_scope, evidence_vault=vault, simulation_mode=False)
    state = create_initial_state("asm-fp-test", {"type": "web", "value": "http://192.168.100.5:8080"}, {"type": "find_cve"}, auth_scope, "targets: [192.168.100.5]")
    state["observations"] = [{
        "observation_type": "vuln_candidate",
        "raw_evidence_id": art.evidence_id,
        "tool": "nuclei",
        "target": "192.168.100.5",
        "data": {"name": "Path Traversal", "template_id": "cve-2021-41773"},
    }]
    res = orchestrator.verify_finding_node(state)
    assert len(res["findings"]) == 0
    assert len(res["rejected_findings"]) == 1
    assert "tampering" in res["rejected_findings"][0]["verification_method"].lower()


# 3. Reproduced response differs from detector output -> reject
def test_case_03_reproduced_response_mismatch_rejects(auth_scope, tmp_path: Path) -> None:
    vault = EvidenceVault(tmp_path / "vault")
    art = vault.store_artifact("asm-fp-test", "nuclei", "root:x:0:0:root:/root:/bin/bash\n", "nuclei")

    reproducer = FindingReproducer(scope=auth_scope, evidence_vault=vault)
    mock_client = MagicMock()
    # Target was patched; now returns 404 Not Found
    mock_client.request.return_value = MagicMock(status_code=404, text="Not Found", content=b"Not Found", headers={})
    reproducer._client = mock_client

    orchestrator = AssessmentOrchestrator(scope=auth_scope, evidence_vault=vault, reproducer=reproducer, simulation_mode=False)
    state = create_initial_state("asm-fp-test", {"type": "web", "value": "http://192.168.100.5:8080"}, {"type": "find_cve"}, auth_scope, "targets: [192.168.100.5]")
    state["observations"] = [{
        "observation_type": "vuln_candidate",
        "raw_evidence_id": art.evidence_id,
        "tool": "nuclei",
        "target": "192.168.100.5",
        "data": {"name": "Path Traversal", "template_id": "cve-2021-41773", "matched_at": "http://192.168.100.5:8080/icons/.%2e/etc/passwd"},
    }]
    res = orchestrator.verify_finding_node(state)
    assert len(res["findings"]) == 0
    assert len(res["rejected_findings"]) == 1
    assert "mismatch" in res["rejected_findings"][0]["verification_method"].lower()


# 4. ZAP passive alert only -> VALIDATED max
def test_case_04_zap_passive_alert_max_validated(auth_scope, tmp_path: Path) -> None:
    vault = EvidenceVault(tmp_path / "vault")
    art = vault.store_artifact("asm-fp-test", "zap", '{"alert": "Passive Header Missing"}', "zap")

    orchestrator = AssessmentOrchestrator(scope=auth_scope, evidence_vault=vault, simulation_mode=False)
    state = create_initial_state("asm-fp-test", {"type": "web", "value": "http://192.168.100.5:8080"}, {"type": "find_cve"}, auth_scope, "targets: [192.168.100.5]")
    state["observations"] = [{
        "observation_type": "vuln_candidate",
        "raw_evidence_id": art.evidence_id,
        "tool": "zap",
        "target": "192.168.100.5",
        "data": {"name": "Missing Header", "template_id": "zap-passive-10020", "matched_at": "http://192.168.100.5:8080/"},
    }]
    res = orchestrator.verify_finding_node(state)
    assert len(res["findings"]) == 1
    assert res["findings"][0]["confidence"] == ConfidenceLevel.VALIDATED.value


# 5. Directory listing marker on normal index page -> reject
def test_case_05_directory_listing_on_normal_index_rejected() -> None:
    req = {"path": "/app/"}
    resp = {"status_code": 200, "body": "<title>Index of /app</title>"}
    # Normal baseline index has the same marker
    baseline = {"status_code": 200, "body": "<title>Index of /app</title>"}

    res = validate_claim("directory_listing", req, resp, baseline)
    assert res.valid is False
    assert "Negative control failed" in res.reason


# 6. SQL error string in a generic 500 page -> reject
def test_case_06_sql_error_in_generic_500_rejected() -> None:
    req = {"query": "test'"}
    # Baseline server already emits SQL error string on normal paths
    baseline = {"body": "Database Warning: mysql_connect error"}
    resp = {"status_code": 500, "body": "Database Warning: mysql_connect error"}

    res = validate_claim("sql_injection", req, resp, baseline)
    assert res.valid is False
    assert "Negative control failed" in res.reason


# 7. Missing header claim where the header is actually present -> reject
def test_case_07_missing_header_when_present_rejected() -> None:
    req = {"header_name": "x-frame-options"}
    resp = {"headers": {"server": "apache", "x-frame-options": "DENY"}}

    res = validate_claim("missing_security_header", req, resp)
    assert res.valid is False
    assert "is present" in res.reason


# 8. Default credentials claim with no session marker -> reject
def test_case_08_default_credentials_no_session_rejected() -> None:
    req = {"username": "admin", "password": "password"}
    # Response has no Set-Cookie session token or dashboard redirect
    resp = {"status_code": 200, "headers": {}, "body": "<html><body>Invalid login or password</body></html>"}

    res = validate_claim("default_credentials", req, resp)
    assert res.valid is False
    assert "No authenticated session" in res.reason


# 9. Reproduction blocked by scope -> UNVERIFIABLE, not CONFIRMED
def test_case_09_reproduction_blocked_by_scope_unverifiable(auth_scope, tmp_path: Path) -> None:
    vault = EvidenceVault(tmp_path / "vault")
    art = vault.store_artifact("asm-fp-test", "nuclei", "root:x:0:0:root:/root:/bin/bash\n", "nuclei")

    orchestrator = AssessmentOrchestrator(scope=auth_scope, evidence_vault=vault, simulation_mode=False)
    state = create_initial_state("asm-fp-test", {"type": "web", "value": "http://192.168.100.5:8080"}, {"type": "find_cve"}, auth_scope, "targets: [192.168.100.5]")
    # Observation points to an unauthorized host: 10.99.99.99
    state["observations"] = [{
        "observation_type": "vuln_candidate",
        "raw_evidence_id": art.evidence_id,
        "tool": "nuclei",
        "target": "10.99.99.99",
        "data": {"name": "Path Traversal Out of Scope", "template_id": "cve-2021-41773", "matched_at": "http://10.99.99.99:8080/icons/.%2e/etc/passwd"},
    }]
    res = orchestrator.verify_finding_node(state)
    assert len(res["findings"]) == 1
    assert res["findings"][0]["confidence"] == ConfidenceLevel.UNVERIFIABLE.value


# 10. Simulation finding -> SIMULATED_UNVERIFIED
def test_case_10_simulation_finding_produces_simulated_unverified(auth_scope, tmp_path: Path) -> None:
    vault = EvidenceVault(tmp_path / "vault")
    art = vault.store_artifact("asm-fp-test", "nuclei", "root:x:0:0:root:/root:/bin/bash\n", "nuclei")

    orchestrator = AssessmentOrchestrator(scope=auth_scope, evidence_vault=vault, simulation_mode=True)
    state = create_initial_state("asm-fp-test", {"type": "web", "value": "http://192.168.100.5:8080"}, {"type": "find_cve"}, auth_scope, "targets: [192.168.100.5]")
    state["simulation_mode"] = True
    state["observations"] = [{
        "observation_type": "vuln_candidate",
        "raw_evidence_id": art.evidence_id,
        "tool": "nuclei",
        "target": "192.168.100.5",
        "data": {"name": "Simulated Path Traversal", "template_id": "cve-2021-41773", "matched_at": "http://192.168.100.5:8080/icons/.%2e/etc/passwd"},
    }]
    res = orchestrator.verify_finding_node(state)
    assert len(res["findings"]) == 1
    assert res["findings"][0]["confidence"] == ConfidenceLevel.SIMULATED_UNVERIFIED.value

