"""Regression tests for the four reported autonomous-agent failure modes.

1. Repeated tool timeouts must be diagnosed once, fall back once, then stop the
   affected branch while preserving already collected observations.
2. Failure diagnosis must be structured by source; a tool timeout is not an AI
   gateway outage.
3. The event feed must attribute a failed execution to the tool that actually
   ran, even when the planner had proposed a different tool.
4. Completion must distinguish zero-host success, partial completion and an
   honest failure before useful observations.
"""

from __future__ import annotations

from typing import Any

from core.errors import (
    FailureCode,
    FailureSource,
    classify_failure,
    classify_failure_from_state,
)
from core.executor.tool_identity import resolve_execution_tool_identity
from engine.nodes.diagnose_failure import diagnose_execution_environment
from engine.nodes.evaluate_completion import classify_recon_result, evaluate_completion
from engine.recovery import apply_timeout_fallback_policy, timeout_branch_key


# ---------------------------------------------------------------------------
# Problem 2: structured error classification
# ---------------------------------------------------------------------------


def test_nmap_timeout_is_tool_timeout_not_gateway_failure() -> None:
    error = "Tool execution for 'nmap' timed out after 30s"
    assert classify_failure(error, tool_name="nmap") == FailureCode.TOOL_TIMEOUT.value
    assert classify_failure(error, source=FailureSource.TOOL) == FailureCode.TOOL_TIMEOUT.value
    # Even a bare, unsourced tool-style timeout must not be called a Bifrost outage.
    assert classify_failure("tool subprocess timeout") == FailureCode.TOOL_TIMEOUT.value


def test_gateway_planner_target_and_policy_failures_are_distinct() -> None:
    assert (
        classify_failure("503 Service Unavailable: Bifrost gateway offline")
        == FailureCode.LLM_UNREACHABLE.value
    )
    assert (
        classify_failure("Invalid LLM response: expected JSON action decision")
        == FailureCode.PLANNER_FAILURE.value
    )
    assert (
        classify_failure("no route to host 192.168.100.5", source=FailureSource.TOOL)
        == FailureCode.TARGET_UNREACHABLE.value
    )
    assert (
        classify_failure("Action blocked by policy: target out of scope")
        == FailureCode.POLICY_DENIED.value
    )


def test_state_based_classification_uses_deterministic_diagnosis() -> None:
    state = {
        "failure_diagnosis": {
            "classification": "TIMEOUT",
            "explanation": "Tool 'nmap' timed out waiting for response from target.",
        },
        "recovery": {"last_failure_type": "RECOVERABLE_TIMEOUT"},
        "stop_reason": "Tool execution for 'nmap' timed out after 30s",
    }
    assert classify_failure_from_state(state) == FailureCode.TOOL_TIMEOUT.value

    gateway_state = {
        "failure_diagnosis": None,
        "recovery": {},
        "stop_reason": "BifrostAIError: all providers unavailable",
    }
    assert classify_failure_from_state(gateway_state) == FailureCode.LLM_UNREACHABLE.value


# ---------------------------------------------------------------------------
# Problem 1: bounded timeout diagnosis and fallback
# ---------------------------------------------------------------------------


def test_environment_diagnosis_is_collected_without_retrying() -> None:
    state = {
        "capabilities": [
            {"tool": "nmap", "available": False, "reason": "binary missing from PATH"}
        ],
        "connectivity_routes": {"lab": {"status": "ESTABLISHED"}},
        "discovered_assets": ["192.168.100.5"],
        "observations": [{"observation_type": "service_version"}],
        "budget": {},
    }
    diagnosis = diagnose_execution_environment(state, tool_name="nmap")
    assert diagnosis["tool_name"] == "nmap"
    assert diagnosis["tool_available"] is False
    assert diagnosis["observations_preserved"] == 1
    assert diagnosis["routes_established"] == 1
    assert diagnosis["recommendation"]


def test_timeout_budget_allows_one_fallback_then_abandons_branch() -> None:
    recovery: dict[str, Any] = {
        "consecutive_failures": 0,
        "max_consecutive_failures": 5,
        "timeout_branches": {},
        "abandoned_branches": [],
    }
    branch = timeout_branch_key(
        {"tool_name": "nmap", "target_host": "192.168.100.5", "action_category": "network_recon"}
    )

    recovery, can_continue = apply_timeout_fallback_policy(
        recovery, branch, has_partial_observations=True
    )
    assert can_continue is True
    assert recovery["timeout_branches"][branch]["timeouts"] == 1
    assert recovery["timeout_branches"][branch]["fallback_attempted"] is True
    assert branch not in recovery["abandoned_branches"]

    recovery, can_continue = apply_timeout_fallback_policy(
        recovery, branch, has_partial_observations=True
    )
    assert can_continue is False
    assert recovery["timeout_branches"][branch]["abandoned"] is True
    assert branch in recovery["abandoned_branches"]


# ---------------------------------------------------------------------------
# Problem 3: authoritative tool identity in execution telemetry
# ---------------------------------------------------------------------------


def test_event_tool_identity_comes_from_execution_not_latest_proposal() -> None:
    state = {
        "current_action": {
            "action_id": "act-http-2",
            "tool_name": "http_probe",
            "target_host": "192.168.100.5",
        },
        "recovery": {"last_failed_tool": "http_probe"},
        "executed_actions": [
            {
                "action_id": "act-nmap-1",
                "tool_name": "nmap",
                "target_host": "192.168.100.5",
                "failed": True,
                "exit_code": 124,
                "error": "Tool execution for 'nmap' timed out after 30s",
            }
        ],
        "available_tools": [{"tool_name": "nmap"}, {"tool_name": "http_probe"}],
    }
    identity = resolve_execution_tool_identity(state)
    assert identity.tool == "nmap"
    assert identity.proposed_tool == "http_probe"
    assert identity.mismatch is True
    assert identity.error_tool == "nmap"


def test_event_tool_identity_agrees_when_no_mismatch() -> None:
    state = {
        "current_action": {"tool_name": "http_probe", "action_id": "act-http-1"},
        "executed_actions": [
            {"tool_name": "http_probe", "action_id": "act-http-1", "failed": True, "error": "connection refused"}
        ],
        "available_tools": [{"tool_name": "http_probe"}],
    }
    identity = resolve_execution_tool_identity(state)
    assert identity.tool == "http_probe"
    assert identity.mismatch is False


# ---------------------------------------------------------------------------
# Problem 4: honest recon completion semantics
# ---------------------------------------------------------------------------


def test_zero_host_clean_scan_is_not_equivalent_to_partial_or_failed() -> None:
    clean = classify_recon_result(
        discovered_assets=[],
        discovered_services=[],
        observations=[],
        executed_actions=[{"tool_name": "nmap", "exit_code": 0, "failed": False}],
    )
    partial = classify_recon_result(
        discovered_assets=[],
        discovered_services=[],
        observations=[{"observation_type": "vuln_candidate"}],
        executed_actions=[
            {"tool_name": "nmap", "exit_code": 0, "failed": False},
            {"tool_name": "http_probe", "exit_code": 1, "failed": True},
        ],
    )
    failed = classify_recon_result(
        discovered_assets=[],
        discovered_services=[],
        observations=[],
        executed_actions=[{"tool_name": "nmap", "exit_code": 124, "failed": True}],
    )

    assert clean["outcome"] == "NO_HOSTS_FOUND"
    assert partial["outcome"] == "PARTIAL_SUCCESS"
    assert failed["outcome"] == "FAILED"
    assert len({clean["outcome"], partial["outcome"], failed["outcome"]}) == 3


def test_evaluate_completion_reports_zero_host_recon() -> None:
    result = evaluate_completion(
        objective={"type": "reconnaissance_complete"},
        findings=[],
        discovered_assets=[],
        discovered_services=[],
        budget={"iterations_used": 1, "max_iterations": 5},
        cancellation={},
        recovery={},
        observations=[],
        executed_actions=[{"tool_name": "nmap", "exit_code": 0, "failed": False}],
    )
    assert result["is_completed"] is True
    assert result["outcome"] == "NO_HOSTS_FOUND"
    assert "zero hosts" in result["summary"].lower()
