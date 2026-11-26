"""Tests for simulation confidence gating and foothold prohibition (D-02, LE-08).

Validates:
- Simulated findings can never be labeled CONFIRMED; must be SIMULATED_UNVERIFIED.
- Simulated findings never create footholds.
- Completion evaluation ignores simulated findings from confirmed success criteria.
"""

from typing import Any, cast
import pytest

from engine.graph import AssessmentOrchestrator, create_initial_state
from engine.nodes.evaluate_completion import evaluate_completion
from packages.contracts.findings import ConfidenceLevel
from packages.contracts.scope import ScopeDocument

SCOPE_YAML = """
schema_version: "1.0"
assessment_id: "scope-sim-test"
name: "Simulation Test Scope"
created_at: "2026-11-10T00:00:00Z"
targets:
  allowed_hosts: ["192.168.100.5"]
  denied_hosts: ["169.254.169.254", "127.0.0.1"]
ports:
  allowed_ports: [8080]
  denied_ports: [22, 25, 445]
actions:
  allowed_categories: ["network_recon", "web_crawl", "active_template_check"]
"""


@pytest.fixture
def test_scope() -> ScopeDocument:
    from core.scope.validator import ScopeValidator
    return ScopeValidator.parse_yaml_string(SCOPE_YAML)


def test_simulation_finding_is_never_confirmed(test_scope: ScopeDocument, tmp_path: Any) -> None:
    """LE-08: In simulation mode, verified findings have confidence SIMULATED_UNVERIFIED, never CONFIRMED."""
    from core.evidence.evidence_vault import EvidenceVault

    vault = EvidenceVault(base_dir=tmp_path / "artifacts")
    # Save dummy evidence so integrity check passes
    artifact = vault.store_artifact(
        assessment_id="asm-sim-conf-001",
        tool_name="nuclei",
        raw_content='{"template-id": "cve-2021-41773", "info": {"severity": "critical"}}',
        cmd="nuclei -target http://192.168.100.5:8080",
    )

    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=True,
        evidence_vault=vault,
    )

    state = dict(
        create_initial_state(
            assessment_id="asm-sim-conf-001",
            target={"type": "web", "value": "http://192.168.100.5:8080"},
            objective={"type": "discover_services"},
            scope=test_scope,
            scope_yaml_raw=SCOPE_YAML,
        )
    )
    state["simulation_mode"] = True
    state["execution_mode"] = "simulation"
    state["evidence_refs"] = [{"evidence_id": artifact.evidence_id, "sha256": artifact.sha256}]
    state["observations"] = [
        {
            "observation_type": "vuln_candidate",
            "raw_evidence_id": artifact.evidence_id,
            "target": "192.168.100.5",
            "tool": "nuclei",
            "data": {
                "template_id": "cve-2021-41773",
                "name": "Apache Path Traversal",
                "severity": "CRITICAL",
                "matched_at": "http://192.168.100.5:8080/cgi-bin/.%%32%65/.%%32%65/bin/sh",
                "demonstrated_execution": "uid=1(daemon) gid=1(daemon)",
            },
        }
    ]

    res = orchestrator.verify_finding_node(cast(Any, state))
    findings = res["findings"]
    assert len(findings) == 1
    assert findings[0]["confidence"] == ConfidenceLevel.SIMULATED_UNVERIFIED.value
    assert findings[0]["confidence"] != ConfidenceLevel.CONFIRMED.value


def test_simulation_finding_creates_no_foothold(test_scope: ScopeDocument, tmp_path: Any) -> None:
    """LE-08: Even with demonstrated RCE, simulated findings never establish a foothold."""
    from core.evidence.evidence_vault import EvidenceVault

    vault = EvidenceVault(base_dir=tmp_path / "artifacts")
    artifact = vault.store_artifact(
        assessment_id="asm-sim-fh-001",
        tool_name="nuclei",
        raw_content='{"template-id": "rce-exploit"}',
        cmd="nuclei -target http://192.168.100.5:8080",
    )

    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=True,
        evidence_vault=vault,
    )

    state = dict(
        create_initial_state(
            assessment_id="asm-sim-fh-001",
            target={"type": "web", "value": "http://192.168.100.5:8080"},
            objective={"type": "discover_services"},
            scope=test_scope,
            scope_yaml_raw=SCOPE_YAML,
        )
    )
    state["simulation_mode"] = True
    state["execution_mode"] = "simulation"
    state["evidence_refs"] = [{"evidence_id": artifact.evidence_id, "sha256": artifact.sha256}]
    state["observations"] = [
        {
            "observation_type": "vuln_candidate",
            "raw_evidence_id": artifact.evidence_id,
            "target": "192.168.100.5",
            "tool": "nuclei",
            "data": {
                "template_id": "rce-shell",
                "name": "Remote Code Execution",
                "severity": "CRITICAL",
                "command_output": "root:x:0:0:root:/root:/bin/bash",
                "demonstrated_execution": True,
            },
        }
    ]

    res = orchestrator.verify_finding_node(cast(Any, state))
    footholds = res.get("footholds", [])
    assert len(footholds) == 0, "Simulation mode must NEVER create a foothold"


def test_completion_ignores_simulated_findings() -> None:
    """LE-08: evaluate_completion excludes SIMULATED_UNVERIFIED findings from confirmed count."""
    objective = {"type": "find_cve", "required_findings": 1}
    simulated_findings = [
        {
            "finding_id": "find-sim-1",
            "title": "Simulated Flaw",
            "confidence": "SIMULATED_UNVERIFIED",
            "status": "SIMULATED_UNVERIFIED",
            "evidence_ids": ["ev-123"],
        }
    ]

    eval_result = evaluate_completion(
        objective=objective,
        findings=simulated_findings,
        discovered_assets=["192.168.100.5"],
        discovered_services=[{"port": 8080, "service": "http"}],
        budget={"iterations_used": 20, "max_iterations": 20},  # Budget reached
        cancellation={},
        recovery={},
    )

    # Since findings are simulated and not CONFIRMED, outcome on budget exhaustion is FAILED, not PARTIAL_SUCCESS
    assert eval_result["outcome"] == "FAILED"
    assert "Found 0 confirmed findings" in eval_result["summary"]
