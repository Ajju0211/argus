"""Security Tests for 3-Layer Verification Pipeline (FV-04)."""

from pathlib import Path
from unittest.mock import MagicMock
import pytest

from core.evidence.evidence_vault import EvidenceVault
from core.findings.reproducer import FindingReproducer
from engine.graph import AssessmentOrchestrator, create_initial_state
from packages.contracts.findings import ConfidenceLevel, LayerStatus
from packages.contracts.scope import normalize_scope


@pytest.fixture
def auth_scope():
    return normalize_scope({
        "assessment_id": "asm-pipe-test",
        "targets": {"allowed_hosts": ["192.168.100.5"]},
        "ports": {"allowed_ports": [8080]},
        "actions": {"allowed_categories": ["network_recon", "active_template_check", "web_crawl"]},
    })


def test_integrity_failure_rejects(auth_scope, tmp_path: Path) -> None:
    """FV-04: Tampered evidence fails integrity layer and places finding in rejected_findings."""
    vault = EvidenceVault(tmp_path / "vault")
    art = vault.store_artifact(
        assessment_id="asm-pipe-test",
        tool_name="nuclei",
        raw_content="root:x:0:0:root:/root:/bin/bash\n",
        cmd="nuclei",
    )

    # Tamper with file on disk directly
    Path(art.file_path).write_text("TAMPERED CONTENT")

    orchestrator = AssessmentOrchestrator(
        scope=auth_scope,
        evidence_vault=vault,
        simulation_mode=False,
    )

    state = create_initial_state(
        assessment_id="asm-pipe-test",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "find_cve"},
        scope=auth_scope,
        scope_yaml_raw="targets: [192.168.100.5]",
    )
    state["observations"] = [
        {
            "observation_type": "vuln_candidate",
            "raw_evidence_id": art.evidence_id,
            "tool": "nuclei",
            "target": "192.168.100.5",
            "data": {
                "name": "Apache Path Traversal",
                "template_id": "cve-2021-41773",
                "matched_at": "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd",
            },
        }
    ]

    res = orchestrator.verify_finding_node(state)
    assert len(res["findings"]) == 0
    assert len(res["rejected_findings"]) == 1
    assert "Evidence tampering detected" in res["rejected_findings"][0]["verification_method"]


def test_validity_failure_rejects(auth_scope, tmp_path: Path) -> None:
    """FV-04: Claim validation failure (e.g. 500 error page) marks candidate as REJECTED."""
    vault = EvidenceVault(tmp_path / "vault")
    # Artifact contains 500 error reflection, not true command output
    art = vault.store_artifact(
        assessment_id="asm-pipe-test",
        tool_name="nuclei",
        raw_content="<html>500 Server Error: Syntax error in command</html>",
        cmd="nuclei",
    )

    orchestrator = AssessmentOrchestrator(
        scope=auth_scope,
        evidence_vault=vault,
        simulation_mode=False,
    )

    state = create_initial_state(
        assessment_id="asm-pipe-test",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "find_cve"},
        scope=auth_scope,
        scope_yaml_raw="targets: [192.168.100.5]",
    )
    state["observations"] = [
        {
            "observation_type": "vuln_candidate",
            "raw_evidence_id": art.evidence_id,
            "tool": "nuclei",
            "target": "192.168.100.5",
            "data": {
                "name": "Command Injection Reflection",
                "template_id": "rce-test",
                "status_code": 500,
                "matched_at": "http://192.168.100.5:8080/cgi-bin/test",
            },
        }
    ]

    res = orchestrator.verify_finding_node(state)
    assert len(res["findings"]) == 0
    assert len(res["rejected_findings"]) == 1
    assert "Claim validity check failed" in res["rejected_findings"][0]["verification_method"]


def test_zap_passive_cannot_confirm(auth_scope, tmp_path: Path) -> None:
    """FV-04: ZAP passive scan alert reaches VALIDATED at most, never CONFIRMED."""
    vault = EvidenceVault(tmp_path / "vault")
    art = vault.store_artifact(
        assessment_id="asm-pipe-test",
        tool_name="zap",
        raw_content='{"alert": "Missing Anti-clickjacking Header"}',
        cmd="zap",
    )

    orchestrator = AssessmentOrchestrator(
        scope=auth_scope,
        evidence_vault=vault,
        simulation_mode=False,
    )

    state = create_initial_state(
        assessment_id="asm-pipe-test",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "find_cve"},
        scope=auth_scope,
        scope_yaml_raw="targets: [192.168.100.5]",
    )
    state["observations"] = [
        {
            "observation_type": "vuln_candidate",
            "raw_evidence_id": art.evidence_id,
            "tool": "zap",
            "target": "192.168.100.5",
            "data": {
                "name": "Missing Anti-clickjacking Header",
                "template_id": "zap-passive-10020",
                "matched_at": "http://192.168.100.5:8080/",
            },
        }
    ]

    res = orchestrator.verify_finding_node(state)
    assert len(res["findings"]) == 1
    assert res["findings"][0]["confidence"] == ConfidenceLevel.VALIDATED.value


def test_confirmed_only_after_reproduction(auth_scope, tmp_path: Path) -> None:
    """FV-04: Active path traversal observation reaches CONFIRMED after successful reproduction."""
    vault = EvidenceVault(tmp_path / "vault")
    art = vault.store_artifact(
        assessment_id="asm-pipe-test",
        tool_name="nuclei",
        raw_content="root:x:0:0:root:/root:/bin/bash\n",
        cmd="nuclei",
    )

    reproducer = FindingReproducer(scope=auth_scope, evidence_vault=vault)
    mock_client = MagicMock()
    probe_resp = MagicMock()
    probe_resp.status_code = 200
    probe_resp.text = "root:x:0:0:root:/root:/bin/bash\n"
    probe_resp.content = b"root:x:0:0:root:/root:/bin/bash\n"
    probe_resp.headers = {"content-type": "text/plain"}

    base_resp = MagicMock()
    base_resp.status_code = 404
    base_resp.text = "Not Found"
    base_resp.headers = {"content-type": "text/html"}

    mock_client.request.return_value = probe_resp
    mock_client.get.return_value = base_resp
    reproducer._client = mock_client

    orchestrator = AssessmentOrchestrator(
        scope=auth_scope,
        evidence_vault=vault,
        reproducer=reproducer,
        simulation_mode=False,
    )

    state = create_initial_state(
        assessment_id="asm-pipe-test",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "find_cve"},
        scope=auth_scope,
        scope_yaml_raw="targets: [192.168.100.5]",
    )
    state["observations"] = [
        {
            "observation_type": "vuln_candidate",
            "raw_evidence_id": art.evidence_id,
            "tool": "nuclei",
            "target": "192.168.100.5",
            "data": {
                "name": "Apache Path Traversal Confirmed",
                "template_id": "cve-2021-41773",
                "matched_at": "http://192.168.100.5:8080/icons/.%2e/%2e%2e/etc/passwd",
            },
        }
    ]

    res = orchestrator.verify_finding_node(state)
    assert len(res["findings"]) == 1
    assert res["findings"][0]["confidence"] == ConfidenceLevel.CONFIRMED.value
    # Verification object has exploitability PASSED
    verif = res["findings"][0].get("verification")
    assert verif is not None
    assert verif["integrity"]["status"] == LayerStatus.PASSED.value
    assert verif["validity"]["status"] == LayerStatus.PASSED.value
    assert verif["exploitability"]["status"] == LayerStatus.PASSED.value

