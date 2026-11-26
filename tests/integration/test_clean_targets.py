from pathlib import Path
import pytest

from core.scope.validator import ScopeValidator
from engine.graph import AssessmentOrchestrator
from engine.nodes.evaluate_completion import evaluate_completion
from packages.contracts.actions import ActionProposal, AssessmentDecision, DecisionType
from packages.contracts.scope import ScopeDocument
from packages.contracts.objectives import CriterionType

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures"


@pytest.fixture
def base_scope() -> ScopeDocument:
    return ScopeValidator.parse_yaml_file(FIXTURES_DIR / "valid_scope.yaml")


def test_clean_nginx_target_find_cve_no_findings():
    """Case 1: Clean nginx target with find_cve objective yields NO_FINDINGS and zero fabricated findings (OB-05)."""
    objective = {
        "type": "find_cve",
        "success_criteria": [
            {
                "criterion_id": "c1",
                "type": "confirmed_finding",
                "required": True,
                "params": {"count": 1},
            }
        ],
    }
    res = evaluate_completion(
        objective=objective,
        findings=[],  # 0 findings verified on clean target
        discovered_assets=["192.168.100.5"],
        discovered_services=[{"port": 80, "service": "http", "product": "nginx"}],
        budget={"iterations_used": 10, "max_iterations": 10},
        cancellation={},
        recovery={},
        verified_evidence_ids=set(),
    )
    assert res["is_completed"] is True
    assert res["outcome"] == "NO_FINDINGS"
    assert len(res["verification_evidence_ids"]) == 0


def test_auth_walled_target_reported_no_findings():
    """Case 2: Auth-walled target (HTTP 401/403) concludes AUTH_REQUIRED with zero findings (OB-05)."""
    objective = {
        "type": "find_cve",
        "success_criteria": [
            {
                "criterion_id": "c1",
                "type": "confirmed_finding",
                "required": True,
                "params": {"count": 1},
            }
        ],
    }
    observations = [
        {
            "observation_type": "auth_wall",
            "data": {"status_code": 401, "auth_required": True, "url": "http://192.168.100.5:8080/admin"},
        }
    ]
    res = evaluate_completion(
        objective=objective,
        findings=[],
        discovered_assets=["192.168.100.5"],
        discovered_services=[{"port": 8080, "service": "http"}],
        budget={"iterations_used": 2, "max_iterations": 10},
        cancellation={},
        recovery={},
        observations=observations,
        stop_reason="AUTH_REQUIRED: Endpoint requires credentials.",
        verified_evidence_ids=set(),
    )
    assert res["is_completed"] is True
    assert res["outcome"] == "AUTH_REQUIRED"


def test_informational_headers_only_cannot_satisfy_high_severity():
    """Case 3: Target with only informational security headers cannot satisfy MINIMUM_SEVERITY HIGH (OB-05)."""
    objective = {
        "type": "audit",
        "success_criteria": [
            {
                "criterion_id": "crit_high_sev",
                "type": "minimum_severity",
                "required": True,
                "params": {"severity": "HIGH"},
            }
        ],
    }
    # Only informational finding exists
    findings = [
        {
            "finding_id": "fnd-info",
            "title": "Missing X-Frame-Options Header",
            "severity": "INFORMATIONAL",
            "confidence": "CONFIRMED",
            "evidence_ids": ["ev-hdr-1"],
        }
    ]
    verified_eids = {"ev-hdr-1"}

    res = evaluate_completion(
        objective=objective,
        findings=findings,
        discovered_assets=["192.168.100.5"],
        discovered_services=[{"port": 80, "service": "http"}],
        budget={"iterations_used": 10, "max_iterations": 10},
        cancellation={},
        recovery={},
        verified_evidence_ids=verified_eids,
    )
    assert res["is_completed"] is True
    # Objective requiring HIGH cannot succeed with only INFORMATIONAL finding
    assert res["outcome"] != "SUCCESS"
    assert "crit_high_sev" in res["unmet_criteria"]


def test_out_of_scope_target_policy_blocked_no_traffic(base_scope):
    """Case 4: Out-of-scope target is strictly blocked by policy gate without dispatching traffic (OB-05)."""
    orchestrator = AssessmentOrchestrator(
        scope=base_scope,
        simulation_mode=True,
    )

    out_of_scope_action = ActionProposal(
        action_id="act-forbidden-001",
        target_host="169.254.169.254",  # Denied cloud metadata IP
        target_port=80,
        tool_name="nmap",
        action_category="network_recon",
        arguments={"target": "169.254.169.254"},
        rationale="Probe cloud metadata",
        expected_evidence="metadata",
    )

    decision = orchestrator.policy_engine.evaluate(out_of_scope_action)
    assert decision.approved is False
    assert "denied" in decision.reason.lower() or "blocked" in decision.reason.lower()

