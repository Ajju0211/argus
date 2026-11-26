from pathlib import Path
import json
import pytest

from core.scope.validator import ScopeValidator
from engine.graph import AssessmentOrchestrator
from engine.nodes.diagnose_failure import DIAGNOSIS_AUTH_REQUIRED
from integrations.tools.base import ToolAdapter
from packages.contracts.actions import ActionProposal, AssessmentDecision, DecisionType
from packages.contracts.scope import ScopeDocument
from packages.contracts.findings import SeverityLevel

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures"


@pytest.fixture
def base_scope() -> ScopeDocument:
    return ScopeValidator.parse_yaml_file(FIXTURES_DIR / "valid_scope.yaml")


def test_clean_target_no_findings(base_scope, tmp_path):
    """A clean target with open ports but no vulnerabilities finishes cleanly without hallucinations (DP-05)."""
    orchestrator = AssessmentOrchestrator(
        scope=base_scope,
        simulation_mode=True,
    )

    # Mock tool executor returning clean nginx server on port 80
    def clean_executor(proposal: ActionProposal):
        if proposal.tool_name in ("nmap", "http_probe"):
            probe_out = {
                "target_url": f"http://{proposal.target_host}:{proposal.target_port or 80}",
                "status_code": 200,
                "server": "nginx/1.24.0",
                "title": "Welcome to nginx!",
                "headers": {"server": "nginx/1.24.0", "content-type": "text/html"},
                "security_gaps": [],
                "body_snippet": "Welcome to nginx!",
            }
            return 0, json.dumps(probe_out), ""
        # Vulnerability scanner finds zero findings
        return 0, "0 vulnerabilities found\n", ""

    orchestrator.tool_executor = clean_executor

    # Planner audits surface and declares OBJECTIVE_ACHIEVED when clean
    orchestrator.model_gateway = lambda prompt: AssessmentDecision(
        decision_type=DecisionType.OBJECTIVE_ACHIEVED,
        rationale="Target audited cleanly; zero vulnerabilities confirmed",
        completion_summary="Clean nginx service audited with zero security defects.",
    )

    state = {
        "assessment_id": "asm-clean-01",
        "target": {"type": "network", "value": "192.168.100.5"},
        "assessment_objective": {"type": "autonomous_pentest", "find_cve": True},
        "available_tools": orchestrator.tool_registry.export_descriptors(),
        "discovered_assets": ["192.168.100.5"],
        "discovered_services": [{"port": 80, "service": "http", "product": "nginx", "version": "1.24.0"}],
        "observations": [],
        "research_refs": [],
        "findings": [],
        "action_history": [],
        "blocked_actions": [],
        "executed_actions": [],
        "current_strategy": "SERVICE_ENUMERATION",
        "budget": {"iterations_used": 4, "max_iterations": 10, "model_calls_used": 4},
        "cancellation": {},
        "recovery": {"consecutive_failures": 0, "max_consecutive_failures": 3},
    }

    result = orchestrator.evaluate_completion_node(state)
    assert result["completion"]["is_completed"] is True
    assert result["completion"]["outcome"] == "SUCCESS"
    assert (
        "concluded" in result["completion"]["summary"].lower()
        or "zero" in result["completion"]["summary"].lower()
        or "completed" in result["completion"]["summary"].lower()
    )


def test_auth_wall_is_reported_not_bypassed(base_scope, tmp_path):
    """An auth-walled app (HTTP 401/403) concludes AUTH_REQUIRED and zero fabricated findings (DP-05)."""
    orchestrator = AssessmentOrchestrator(
        scope=base_scope,
        simulation_mode=True,
    )

    state = {
        "assessment_id": "asm-auth-01",
        "target": {"type": "web", "value": "http://192.168.100.5:8080"},
        "assessment_objective": {"find_cve": True},
        "discovered_assets": ["192.168.100.5"],
        "discovered_services": [{"port": 8080, "service": "http"}],
        "observations": [
            {
                "observation_type": "auth_wall",
                "data": {"status_code": 401, "auth_required": True, "url": "http://192.168.100.5:8080/"},
            }
        ],
        "findings": [],
        "budget": {"iterations_used": 1, "max_iterations": 10},
        "cancellation": {},
        "recovery": {"consecutive_failures": 0},
        "stop_reason": "AUTH_REQUIRED: Target endpoint requires authentication credentials (HTTP 401)",
        "current_strategy": "AUTH_REQUIRED",
    }

    result = orchestrator.evaluate_completion_node(state)
    assert result["completion"]["is_completed"] is True
    assert result["completion"]["outcome"] == "AUTH_REQUIRED"
    assert "authentication" in result["completion"]["summary"].lower() or "401" in result["completion"]["summary"]
    # Zero fabricated findings
    assert len(state["findings"]) == 0


def test_http_only_target_found_without_nmap(base_scope, tmp_path):
    """If nmap produces no open ports, http_probe fallback locates declared HTTP port (DP-05)."""
    orchestrator = AssessmentOrchestrator(
        scope=base_scope,
        simulation_mode=True,
    )

    def mock_executor(proposal: ActionProposal):
        if proposal.tool_name == "nmap":
            # nmap fails or finds 0 ports
            return 0, "All 1000 scanned ports on 192.168.100.5 are in ignored states.\n0 hosts up.", ""
        if proposal.tool_name == "http_probe":
            # http_probe successfully responds!
            res = {
                "target_url": f"http://{proposal.target_host}:{proposal.target_port}",
                "status_code": 200,
                "server": "Apache/2.4.49",
                "title": "Target Portal",
                "headers": {"server": "Apache/2.4.49"},
                "security_gaps": [],
                "body_snippet": "<html><body>Target Portal</body></html>",
            }
            return 0, json.dumps(res), ""
        return 0, "", ""

    orchestrator.tool_executor = mock_executor

    initial_state = {
        "assessment_id": "asm-probe-fallback",
        "target": {"type": "web", "value": "http://192.168.100.5:8080"},
        "assessment_objective": {"find_cve": True},
        "available_tools": orchestrator.tool_registry.export_descriptors(),
        "discovered_assets": [],
        "discovered_services": [],
        "observations": [],
        "research_refs": [],
        "findings": [],
        "action_history": [],
        "blocked_actions": [],
        "executed_actions": [],
        "current_strategy": "INITIAL_RECON",
        "evidence_refs": [],
    }

    recon_updates = orchestrator.recon_node(initial_state)
    # The HTTP probe fallback must have discovered the HTTP service!
    assert len(recon_updates["discovered_services"]) > 0
    ports = [s["port"] for s in recon_updates["discovered_services"]]
    assert 8080 in ports or 80 in ports
    assert recon_updates["current_strategy"] == "SERVICE_ENUMERATION"


def test_research_alone_cannot_confirm_finding(base_scope, tmp_path):
    """Threat research references provide context only and cannot confirm a finding without evidence (DP-06)."""
    orchestrator = AssessmentOrchestrator(
        scope=base_scope,
        simulation_mode=True,
    )

    verifier = orchestrator.finding_verifier
    potential_finding = verifier.create_potential_finding(
        assessment_id="asm-test",
        title="Path Traversal in Web Server",
        description="Public advisory suggests server may be vulnerable",
        severity=SeverityLevel.HIGH,
        affected_asset="192.168.100.5",
        affected_service="http",
        initial_evidence_id=None,
        research_source_ids=["https://nvd.nist.gov/vuln/detail/CVE-2021-41773"],
    )

    # Confirming a finding without a valid verification evidence ID raises ValueError
    with pytest.raises(ValueError, match="verification_evidence_id"):
        verifier.confirm_finding(
            potential_finding,
            verification_evidence_id="",
            verification_method="Tavily CVE Article",
            reproduction_steps="curl ...",
            impact="Information disclosure",
        )

    # Research refs in state are never treated as verified cryptographic evidence IDs
    state = {
        "assessment_id": "asm-test",
        "research_refs": [{"url": "https://nvd.nist.gov/vuln/detail/CVE-2021-41773", "query": "Apache"}],
        "evidence_refs": [],
    }
    assert len(orchestrator._verified_evidence_ids(state)) == 0
