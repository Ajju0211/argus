from pathlib import Path
import pytest
from core.scope.validator import ScopeValidator
from engine.graph import AssessmentOrchestrator
from packages.contracts.actions import ActionProposal, AssessmentDecision, DecisionType

FIXTURES_DIR = Path(__file__).parent.parent / "fixtures"


@pytest.fixture
def test_scope():
    return ScopeValidator.parse_yaml_file(FIXTURES_DIR / "valid_scope.yaml")


def test_same_fingerprint_not_retried(test_scope):
    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=True,
    )

    action = ActionProposal(
        action_id="act-001",
        target_host="127.0.0.1",
        target_port=8080,
        tool_name="nmap",
        action_category="network_recon",
        arguments={"target": "127.0.0.1", "ports": "8080"},
        rationale="Initial port scan",
        expected_evidence="open ports",
    )
    fp = action.fingerprint()

    # Model gateway returns the exact same proposal that is already in action_history
    orchestrator.model_gateway = lambda prompt: AssessmentDecision(
        decision_type=DecisionType.EXECUTE_ACTION,
        rationale="Re-running scan",
        proposed_action=action,
    )

    state = {
        "assessment_id": "asm-test-01",
        "target": {"type": "network", "value": "127.0.0.1"},
        "assessment_objective": {"discover_services": True},
        "available_tools": [],
        "discovered_assets": ["127.0.0.1"],
        "discovered_services": [],
        "observations": [],
        "research_refs": [],
        "findings": [],
        "action_history": [fp],  # already executed
        "blocked_actions": [],
        "executed_actions": [],
        "current_strategy": "INITIAL_RECON",
        "budget": {"iterations_used": 1, "model_calls_used": 1},
        "cancellation": {},
    }

    result = orchestrator.plan_action_node(state)
    # Must block duplicate proposal without re-running
    assert len(result.get("blocked_actions", [])) > 0
    assert result["blocked_actions"][-1]["reject_reason"] == "Duplicate action fingerprint detected"
    assert "current_action" not in result


def test_two_attempts_then_diagnosis(test_scope):
    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=True,
    )

    # Action fails twice
    action_id = "act-unavailable-tool"
    state = {
        "assessment_id": "asm-test-02",
        "current_action": {"action_id": action_id, "tool_name": "custom_scanner"},
        "executed_actions": [
            {
                "action_id": action_id,
                "tool_name": "custom_scanner",
                "error": "command not found: custom_scanner",
                "exit_code": 127,
                "failed": True,
            }
        ],
        "findings": [],
        "recovery": {
            "consecutive_failures": 1,
            "max_consecutive_failures": 3,
            "active_backoff_seconds": 0.0,
            "last_failure_type": "NON_RECOVERABLE_DEPENDENCY",
            "retry_counts_by_action": {action_id: 2},  # already failed twice
        },
    }

    result = orchestrator.adaptive_recovery_node(state)
    assert result["status"] == "FAILED"
    assert "failure_diagnosis" in result
    assert result["failure_diagnosis"]["classification"] == "TOOL_MISSING"
    assert "Failure bound reached" in result["stop_reason"]


def test_partial_success_on_exhaustion(test_scope):
    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=True,
    )

    action_id = "act-exploit-failure"
    state = {
        "assessment_id": "asm-test-03",
        "current_action": {"action_id": action_id, "tool_name": "nuclei"},
        "executed_actions": [
            {
                "action_id": action_id,
                "tool_name": "nuclei",
                "error": "timed out after 60s",
                "exit_code": 124,
                "failed": True,
            }
        ],
        # Prior findings exist!
        "findings": [
            {
                "finding_id": "fnd-001",
                "title": "Information Disclosure",
                "severity": "MEDIUM",
            }
        ],
        "recovery": {
            "consecutive_failures": 3,  # exhausted
            "max_consecutive_failures": 3,
            "active_backoff_seconds": 0.0,
            "last_failure_type": "RECOVERABLE_TIMEOUT",
            "retry_counts_by_action": {action_id: 3},
        },
    }

    result = orchestrator.adaptive_recovery_node(state)
    # When findings exist, status must be PARTIAL_SUCCESS rather than total FAILED
    assert result["status"] == "PARTIAL_SUCCESS"
    assert result["completion"]["outcome"] == "PARTIAL_SUCCESS"
    assert "failure_diagnosis" in result
