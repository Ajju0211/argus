"""TDD regression suite for ARGUS LangGraph Flow Remediation Plan (LG-01..LG-13)."""

from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest

from core.evidence.evidence_vault import EvidenceVault
from core.executor.tool_registry import ToolRegistry
from engine.graph import AssessmentOrchestrator, create_initial_state
from engine.nodes.diagnose_failure import (
    DIAGNOSIS_INVALID_ARGUMENTS,
    DIAGNOSIS_SERVICE_UNAVAILABLE,
    DIAGNOSIS_TOOL_MISSING,
    classify_action_failure,
)
from engine.nodes.evaluate_completion import evaluate_completion
from engine.planning.selector import ToolSelector
from engine.prompts import SYSTEM_PROMPT
from engine.recovery import FailureType, failure_type_for_diagnosis
from integrations.bifrost.bifrost_client import (
    BifrostAPIError,
    BifrostClient,
    BifrostValidationError,
    create_bifrost_model_gateway,
)
from integrations.tools.http_probe_adapter import HttpProbeAdapter
from integrations.tools.nmap_adapter import NmapAdapter
from integrations.tools.nuclei_adapter import NucleiAdapter
from packages.contracts.actions import ActionProposal, AssessmentDecision, DecisionType
from packages.contracts.scope import ScopeDocument, normalize_scope

TARGET = "192.168.100.5"
TARGET_URL = f"http://{TARGET}:8080"


def _make_scope(allowed_categories: list[str] | None = None) -> ScopeDocument:
    return normalize_scope(
        {
            "assessment_id": "asm-lg-remediation",
            "targets": {
                "allowed_hosts": [TARGET],
                "allowed_subnets": ["192.168.100.0/28"],
                "denied_hosts": ["169.254.169.254"],
            },
            "ports": {"allowed_ports": [80, 443, 8080], "denied_ports": [25]},
            "actions": {
                "allowed_categories": allowed_categories
                or [
                    "network_recon",
                    "service_fingerprint",
                    "web_crawl",
                    "passive_vuln_scan",
                    "active_template_check",
                ]
            },
        }
    )


def _nmap_xml() -> str:
    return (
        '<?xml version="1.0"?>'
        '<nmaprun><host><status state="up"/>'
        f'<address addr="{TARGET}" addrtype="ipv4"/>'
        "<ports>"
        '<port protocol="tcp" portid="8080"><state state="open"/>'
        '<service name="http" product="Apache httpd" version="2.4.49"/>'
        "</port></ports></host></nmaprun>"
    )


def _make_state(
    scope: ScopeDocument,
    *,
    objective: dict[str, Any] | None = None,
    max_iterations: int = 10,
) -> dict[str, Any]:
    return dict(
        create_initial_state(
            assessment_id="asm-lg-remediation",
            target={"type": "web", "value": TARGET_URL},
            objective=objective or {"type": "autonomous_pentest", "required_hosts": 1},
            scope=scope,
            scope_yaml_raw="targets: [192.168.100.5]",
            max_iterations=max_iterations,
        )
    )


# ---------------------------------------------------------------------------
# LG-01: Dynamic LangGraph recursion_limit
# ---------------------------------------------------------------------------


def test_lg01_compute_recursion_limit_scales_with_max_iterations() -> None:
    limit_20 = AssessmentOrchestrator.compute_recursion_limit(20)
    limit_5 = AssessmentOrchestrator.compute_recursion_limit(5)
    assert limit_20 >= 130  # 6 startup + 20 * 5 loop + buffer
    assert limit_5 >= 50


def test_lg01_orchestrator_runs_beyond_default_25_recursion_limit(tmp_path: Path) -> None:
    """Running 6+ full iterations (>36 LangGraph steps) must not hit GraphRecursionError."""
    scope = _make_scope()
    calls = {"n": 0}

    def gateway(prompt: str) -> AssessmentDecision:
        calls["n"] += 1
        n = calls["n"]
        return AssessmentDecision(
            decision_type=DecisionType.EXECUTE_ACTION,
            rationale=f"Probe path /step-{n}",
            proposed_action=ActionProposal(
                action_id=f"act-probe-{n}",
                target_host=TARGET,
                target_port=8080,
                tool_name="http_probe",
                action_category="service_fingerprint",
                arguments={"target": TARGET_URL, "path": f"/step-{n}"},
                rationale=f"Probe /step-{n}",
                expected_evidence="HTTP status",
            ),
        )

    def executor(proposal: ActionProposal) -> tuple[int, str, str]:
        if proposal.tool_name == "nmap":
            return 0, _nmap_xml(), ""
        return 0, json.dumps({"status_code": 200, "url": TARGET_URL, "headers": {}}), ""

    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        model_gateway=gateway,
        tool_executor=executor,
        simulation_mode=True,
    )
    state = _make_state(
        scope,
        objective={"type": "find_cve", "find_cve": True},
        max_iterations=6,
    )
    final = orch.run(state)  # type: ignore[arg-type]

    assert final["budget"]["iterations_used"] == 6
    assert final["completion"]["is_completed"] is True


# ---------------------------------------------------------------------------
# LG-02: SYSTEM_PROMPT wired into BifrostModelGateway
# ---------------------------------------------------------------------------


def test_lg02_bifrost_gateway_sends_system_prompt_by_default() -> None:
    captured_messages: list[dict[str, str]] = []
    decision_json = json.dumps(
        {
            "decision_type": "OBJECTIVE_ACHIEVED",
            "rationale": "Done",
            "completion_summary": "Complete",
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        captured_messages.extend(body.get("messages", []))
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": decision_json}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10, "total_tokens": 30},
            },
        )

    client = BifrostClient(api_key="test-key", transport=httpx.MockTransport(handler))
    gateway = create_bifrost_model_gateway(client)
    decision = gateway("Plan next step")

    assert decision.decision_type == DecisionType.OBJECTIVE_ACHIEVED
    assert captured_messages
    assert captured_messages[0]["role"] == "system"
    assert "ARGUS Autonomous Security Testing Agent" in captured_messages[0]["content"]
    assert SYSTEM_PROMPT.splitlines()[0] in captured_messages[0]["content"]


# ---------------------------------------------------------------------------
# LG-03: Heuristic failover builds valid AssessmentDecision & valid tool args
# ---------------------------------------------------------------------------


def test_lg03_heuristic_failover_produces_valid_decision_on_live_rate_limit(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import time

    monkeypatch.setattr(time, "sleep", lambda _s: None)
    scope = _make_scope()

    def rate_limited_gateway(prompt: str) -> AssessmentDecision:
        raise BifrostAPIError(429, "Rate limit reached on TPM")

    registry = ToolRegistry()
    registry.register(NucleiAdapter())
    registry.register(HttpProbeAdapter())

    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        model_gateway=rate_limited_gateway,
        tool_registry=registry,
        simulation_mode=False,
    )
    state = _make_state(scope)
    state["current_strategy"] = "CVE_VERIFICATION"
    state["discovered_assets"] = [TARGET]
    state["discovered_services"] = [{"host": TARGET, "port": 8080, "service": "http"}]

    update = orch.plan_action_node(state)  # type: ignore[arg-type]

    assert update.get("status") != "FAILED"
    action = update.get("current_action")
    assert action is not None
    if action["tool_name"] == "nuclei":
        assert action["arguments"].get("template")
        # Must validate against NucleiAdapter schema cleanly
        assert registry.get("nuclei").validate_args(action["arguments"]) is True  # type: ignore[union-attr]


# ---------------------------------------------------------------------------
# LG-04: failure_diagnosis cleared on subsequent tool success
# ---------------------------------------------------------------------------


def test_lg04_failure_diagnosis_cleared_after_tool_success(tmp_path: Path) -> None:
    scope = _make_scope()
    seen_prompts: list[str] = []

    def gateway(prompt: str) -> AssessmentDecision:
        seen_prompts.append(prompt)
        n = len(seen_prompts)
        if n == 1:
            return AssessmentDecision(
                decision_type=DecisionType.EXECUTE_ACTION,
                rationale="Try failing probe",
                proposed_action=ActionProposal(
                    action_id="act-1",
                    target_host=TARGET,
                    target_port=8080,
                    tool_name="http_probe",
                    action_category="service_fingerprint",
                    arguments={"target": TARGET_URL, "path": "/fail"},
                    rationale="Try failing probe",
                    expected_evidence="HTTP status",
                ),
            )
        if n == 2:
            return AssessmentDecision(
                decision_type=DecisionType.EXECUTE_ACTION,
                rationale="Try succeeding probe",
                proposed_action=ActionProposal(
                    action_id="act-2",
                    target_host=TARGET,
                    target_port=8080,
                    tool_name="http_probe",
                    action_category="service_fingerprint",
                    arguments={"target": TARGET_URL, "path": "/ok"},
                    rationale="Try succeeding probe",
                    expected_evidence="HTTP status",
                ),
            )
        return AssessmentDecision(
            decision_type=DecisionType.OBJECTIVE_ACHIEVED,
            rationale="Complete",
            completion_summary="Done",
        )

    def executor(proposal: ActionProposal) -> tuple[int, str, str]:
        if proposal.tool_name == "nmap":
            return 0, _nmap_xml(), ""
        if proposal.arguments.get("path") == "/fail":
            return 1, "", "Invalid arguments for http_probe"
        return 0, json.dumps({"status_code": 200, "url": TARGET_URL, "headers": {}}), ""

    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        model_gateway=gateway,
        tool_executor=executor,
        simulation_mode=True,
    )
    final = orch.run(_make_state(scope))  # type: ignore[arg-type]

    assert len(seen_prompts) >= 3
    assert "RECENT FAILURE & RECOVERY CONTEXT" in seen_prompts[1]
    assert "RECENT FAILURE & RECOVERY CONTEXT" not in seen_prompts[2]
    assert final.get("failure_diagnosis") is None


# ---------------------------------------------------------------------------
# LG-05: Substring collisions in diagnose_failure.py
# ---------------------------------------------------------------------------


def test_lg05_localhost_127_not_misclassified_as_tool_missing() -> None:
    res_conn = classify_action_failure(
        signal="Connection refused to http://127.0.0.1:8080",
        exit_code=1,
        stderr="dial tcp 127.0.0.1:8080: connect: connection refused",
        tool_name="http_probe",
    )
    assert res_conn["classification"] == DIAGNOSIS_SERVICE_UNAVAILABLE

    res_args = classify_action_failure(
        signal="Invalid arguments for target http://127.0.0.1:8080",
        exit_code=1,
        stderr="ValidationError: field required",
        tool_name="nuclei",
    )
    assert res_args["classification"] == DIAGNOSIS_INVALID_ARGUMENTS

    res_missing = classify_action_failure(
        signal="Tool nuclei exited with code 127",
        exit_code=127,
        stderr="Binary 'nuclei' is not installed on system PATH.",
        tool_name="nuclei",
    )
    assert res_missing["classification"] == DIAGNOSIS_TOOL_MISSING


def test_lg05_numeric_noise_in_stdout_does_not_trigger_wrong_http_class() -> None:
    res = classify_action_failure(
        signal="Invalid arguments for 'ffuf'",
        exit_code=1,
        stdout="payload size 4012 bytes on port 4290 targeting 127.0.0.1",
        stderr="ValidationError: target must use http",
        tool_name="ffuf",
    )
    assert res["classification"] == DIAGNOSIS_INVALID_ARGUMENTS


# ---------------------------------------------------------------------------
# LG-06: Align diagnose_failure & recovery for non-recoverable target down
# ---------------------------------------------------------------------------


def test_lg06_dns_and_host_unreachable_fails_fast_as_non_recoverable(tmp_path: Path) -> None:
    res = classify_action_failure(
        signal="could not resolve host: missing.invalid",
        exit_code=1,
        stderr="name or service not known",
        tool_name="nmap",
    )
    assert res["retryable"] is False
    assert failure_type_for_diagnosis(res["classification"]) == FailureType.NON_RECOVERABLE_TARGET_DOWN

    scope = _make_scope()
    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        simulation_mode=True,
    )
    state = _make_state(scope)
    state["recovery"] = {
        **state["recovery"],
        "consecutive_failures": 0,
        "max_consecutive_failures": 3,
        "last_error": "could not resolve host: missing.invalid",
        "last_failed_tool": "nmap",
        "last_failed_action_id": "act-dns-1",
    }
    state["executed_actions"] = [
        {
            "action_id": "act-dns-1",
            "tool_name": "nmap",
            "failed": True,
            "error": "could not resolve host: missing.invalid",
            "exit_code": 1,
        }
    ]
    rec_update = orch.adaptive_recovery_node(state)  # type: ignore[arg-type]

    assert rec_update["status"] == "FAILED"
    assert rec_update["completion"]["is_completed"] is True
    assert rec_update["recovery"]["consecutive_failures"] == 1


# ---------------------------------------------------------------------------
# LG-07: Transient retries allowed after backoff; non-transient still blocked
# ---------------------------------------------------------------------------


def test_lg07_transient_timeout_allows_bounded_retry_then_succeeds(tmp_path: Path) -> None:
    scope = _make_scope()
    probe_attempts = {"n": 0}

    def gateway(prompt: str) -> AssessmentDecision:
        if probe_attempts["n"] < 2:
            return AssessmentDecision(
                decision_type=DecisionType.EXECUTE_ACTION,
                rationale="Run probe (retry after transient timeout)",
                proposed_action=ActionProposal(
                    action_id="act-probe",
                    target_host=TARGET,
                    target_port=8080,
                    tool_name="http_probe",
                    action_category="service_fingerprint",
                    arguments={"target": TARGET_URL, "path": "/slow"},
                    rationale="Probe slow endpoint",
                    expected_evidence="HTTP status",
                ),
            )
        return AssessmentDecision(
            decision_type=DecisionType.OBJECTIVE_ACHIEVED,
            rationale="Recovered and done",
            completion_summary="Recovered",
        )

    def executor(proposal: ActionProposal) -> tuple[int, str, str]:
        if proposal.tool_name == "nmap":
            return 0, _nmap_xml(), ""
        if proposal.arguments.get("path") == "/slow":
            probe_attempts["n"] += 1
            if probe_attempts["n"] == 1:
                return 124, "", "Execution timed out after 30s"
            return 0, json.dumps({"status_code": 200, "url": TARGET_URL, "headers": {}}), ""
        return 1, "", "skip"

    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        model_gateway=gateway,
        tool_executor=executor,
        simulation_mode=True,
    )
    final = orch.run(_make_state(scope))  # type: ignore[arg-type]

    assert probe_attempts["n"] == 2
    assert final["recovery"]["last_error"] is None
    assert final["completion"]["outcome"] == "SUCCESS"


def test_lg07_non_transient_invalid_args_still_blocked_if_identical(tmp_path: Path) -> None:
    scope = _make_scope()
    action = ActionProposal(
        action_id="act-bad-args",
        target_host=TARGET,
        target_port=8080,
        tool_name="http_probe",
        action_category="service_fingerprint",
        arguments={"target": TARGET_URL, "path": "/bad"},
        rationale="Same bad args",
        expected_evidence="HTTP status",
    )
    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        model_gateway=lambda _p: AssessmentDecision(
            decision_type=DecisionType.EXECUTE_ACTION,
            rationale="Repeat bad args",
            proposed_action=action,
        ),
        simulation_mode=True,
    )
    state = _make_state(scope)
    state["executed_actions"] = [
        {
            **action.model_dump(),
            "failed": True,
            "error": "Invalid arguments for http_probe",
            "failure_type": FailureType.RECOVERABLE_INVALID_ARGS,
        }
    ]
    update = orch.plan_action_node(state)  # type: ignore[arg-type]
    assert update.get("current_action") is None
    assert update["blocked_actions"][-1]["reject_reason"] == (
        "Action identical to immediately preceding failed action"
    )


# ---------------------------------------------------------------------------
# LG-08: retry_counts_by_action keyed by stable <tool>:<fingerprint>
# ---------------------------------------------------------------------------


def test_lg08_retry_counts_use_stable_tool_fingerprint_and_selector_parses_tool(
    tmp_path: Path,
) -> None:
    scope = _make_scope()
    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        tool_executor=lambda _p: (124, "", "Execution timed out"),
        simulation_mode=True,
    )
    state = _make_state(scope)

    for attempt in range(1, 4):
        prop = ActionProposal(
            action_id=f"act-timeout-{attempt}",
            target_host=TARGET,
            target_port=8080,
            tool_name="http_probe",
            action_category="service_fingerprint",
            arguments={"target": TARGET_URL, "path": "/timeout"},
            rationale="Timeout test",
            expected_evidence="HTTP status",
        )
        state["current_action"] = prop.model_dump()
        exec_upd = orch.execute_tool_node(state)  # type: ignore[arg-type]
        state.update(exec_upd)
        rec_upd = orch.adaptive_recovery_node(state)  # type: ignore[arg-type]
        state.update(rec_upd)

    expected_key = f"http_probe:{prop.fingerprint()}"
    assert state["recovery"]["retry_counts_by_action"][expected_key] == 3
    assert state["status"] == "FAILED"

    # Verify ToolSelector parses tool name from the key without double-counting
    registry = ToolRegistry()
    registry.register(NmapAdapter())
    registry.register(HttpProbeAdapter())
    selector = ToolSelector(registry=registry)
    shortlist = selector.shortlist(state, limit=5, scope=scope)
    probe_cand = next(c for c in shortlist if c.tool_name == "http_probe")
    # 3 failures -> -75 penalty, NOT -150 from double counting retry_map + executed_actions
    assert probe_cand.score_components["failure_penalty"] == -75


# ---------------------------------------------------------------------------
# LG-09: Policy denials / duplicate rejections bounded; strategy preserved; replan_count enforced
# ---------------------------------------------------------------------------


def test_lg09_repeated_policy_denials_halt_early_not_at_max_iterations(tmp_path: Path) -> None:
    scope = _make_scope()
    calls = {"n": 0}

    def out_of_scope_gateway(prompt: str) -> AssessmentDecision:
        calls["n"] += 1
        return AssessmentDecision(
            decision_type=DecisionType.EXECUTE_ACTION,
            rationale="Scan denied host",
            proposed_action=ActionProposal(
                action_id=f"act-oos-{calls['n']}",
                target_host="10.99.99.99",
                target_port=80,
                tool_name="http_probe",
                action_category="service_fingerprint",
                arguments={"target": "http://10.99.99.99", "path": f"/{calls['n']}"},
                rationale="Out of scope",
                expected_evidence="HTTP",
            ),
        )

    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        model_gateway=out_of_scope_gateway,
        tool_executor=lambda p: (0, _nmap_xml(), "") if p.tool_name == "nmap" else (1, "", "no"),
        simulation_mode=True,
    )
    final = orch.run(
        _make_state(scope, objective={"type": "find_cve", "find_cve": True}, max_iterations=20)  # type: ignore[arg-type]
    )

    assert final["completion"]["is_completed"] is True
    assert final["completion"]["outcome"] == "FAILED"
    assert calls["n"] == 3
    assert final["budget"]["iterations_used"] == 3


def test_lg09_duplicate_rejection_does_not_clobber_initial_recon_strategy(
    tmp_path: Path,
) -> None:
    scope = _make_scope()
    action = ActionProposal(
        action_id="act-dup",
        target_host=TARGET,
        target_port=8080,
        tool_name="nmap",
        action_category="network_recon",
        arguments={"target": TARGET, "ports": "8080"},
        rationale="Duplicate scan",
        expected_evidence="ports",
    )
    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        model_gateway=lambda _p: AssessmentDecision(
            decision_type=DecisionType.EXECUTE_ACTION,
            rationale="Duplicate",
            proposed_action=action,
        ),
        simulation_mode=True,
    )
    state = _make_state(scope)
    state["current_strategy"] = "INITIAL_RECON"
    state["discovered_services"] = []
    state["action_history"] = [action.fingerprint()]

    update = orch.plan_action_node(state)  # type: ignore[arg-type]
    assert update.get("current_strategy", "INITIAL_RECON") != "CVE_VERIFICATION"


def test_lg09_replan_count_bound_stops_thrashing(tmp_path: Path) -> None:
    scope = _make_scope()
    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        simulation_mode=True,
    )
    state = _make_state(scope)
    state["replan_count"] = 8  # At max replan ceiling
    state["recovery"] = {
        **state["recovery"],
        "consecutive_failures": 0,
        "max_consecutive_failures": 3,
        "last_error": "Invalid arguments for http_probe",
        "last_failed_tool": "http_probe",
        "last_failed_action_id": "act-thrash",
    }
    state["executed_actions"] = [
        {
            "action_id": "act-thrash",
            "tool_name": "http_probe",
            "failed": True,
            "error": "Invalid arguments for http_probe",
            "exit_code": 1,
        }
    ]
    rec_upd = orch.adaptive_recovery_node(state)  # type: ignore[arg-type]
    assert rec_upd["status"] == "FAILED"
    assert rec_upd["completion"]["is_completed"] is True


# ---------------------------------------------------------------------------
# LG-10: Unified failure bounds & success_criteria duration/failure guards
# ---------------------------------------------------------------------------


def test_lg10_consecutive_failures_returns_partial_success_when_confirmed_findings_exist() -> None:
    res = evaluate_completion(
        objective={"type": "find_cve", "find_cve": True},
        findings=[
            {
                "finding_id": "fnd-1",
                "title": "SQLi",
                "confidence": "CONFIRMED",
                "evidence_ids": ["ev-1"],
            }
        ],
        discovered_assets=[TARGET],
        discovered_services=[{"host": TARGET, "port": 8080, "service": "http"}],
        budget={"iterations_used": 3, "max_iterations": 20},
        cancellation={"is_cancelled": False},
        recovery={"consecutive_failures": 4, "max_consecutive_failures": 3},
        verified_evidence_ids={"ev-1"},
    )
    assert res["is_completed"] is True
    assert res["outcome"] == "PARTIAL_SUCCESS"


def test_lg10_success_criteria_enforces_duration_and_consecutive_failures() -> None:
    objective = {
        "type": "custom_eval",
        "success_criteria": [
            {
                "criterion_id": "c1",
                "type": "confirmed_finding",
                "required": True,
                "params": {"count": 1},
            }
        ],
    }
    expired_start = (datetime.now(UTC) - timedelta(seconds=2000)).isoformat()
    res_timeout = evaluate_completion(
        objective=objective,
        findings=[],
        discovered_assets=[TARGET],
        discovered_services=[{"host": TARGET, "port": 8080, "service": "http"}],
        budget={"iterations_used": 2, "max_iterations": 20, "max_duration_seconds": 1800},
        cancellation={"is_cancelled": False},
        recovery={"consecutive_failures": 0, "max_consecutive_failures": 3},
        started_at=expired_start,
        verified_evidence_ids=set(),
    )
    assert res_timeout["is_completed"] is True
    assert res_timeout["outcome"] in ("FAILED", "NO_FINDINGS")

    res_failures = evaluate_completion(
        objective=objective,
        findings=[],
        discovered_assets=[TARGET],
        discovered_services=[{"host": TARGET, "port": 8080, "service": "http"}],
        budget={"iterations_used": 2, "max_iterations": 20, "max_duration_seconds": 1800},
        cancellation={"is_cancelled": False},
        recovery={"consecutive_failures": 4, "max_consecutive_failures": 3},
        verified_evidence_ids=set(),
    )
    assert res_failures["is_completed"] is True
    assert res_failures["outcome"] in ("FAILED", "NO_FINDINGS")


# ---------------------------------------------------------------------------
# LG-11: Scope filtering in ToolSelector & enriched prompt context
# ---------------------------------------------------------------------------


def test_lg11_plan_action_passes_scope_to_tool_selector_and_prompt(tmp_path: Path) -> None:
    scope = _make_scope(allowed_categories=["network_recon"])
    captured: list[str] = []

    def gateway(prompt: str) -> AssessmentDecision:
        captured.append(prompt)
        return AssessmentDecision(
            decision_type=DecisionType.OBJECTIVE_ACHIEVED,
            rationale="Inspect prompt",
            completion_summary="Done",
        )

    registry = ToolRegistry()
    registry.register(NmapAdapter())
    registry.register(NucleiAdapter())
    registry.register(HttpProbeAdapter())

    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        model_gateway=gateway,
        tool_registry=registry,
        simulation_mode=True,
    )
    state = _make_state(scope)
    state["executed_actions"] = [
        {
            "action_id": "act-recon-001",
            "tool_name": "nmap",
            "target_host": TARGET,
            "target_port": 8080,
            "arguments": {"target": TARGET, "ports": "8080"},
        }
    ]
    orch.plan_action_node(state)  # type: ignore[arg-type]

    assert captured
    prompt = captured[0]
    # Nuclei (active_template_check) must be excluded by scope allowed_categories
    assert "- Tool: nuclei" not in prompt
    # Scope summary and human-readable executed actions must be visible
    assert "AUTHORIZED SCOPE BOUNDARIES" in prompt
    assert "network_recon" in prompt
    assert "act-recon-001" in prompt


# ---------------------------------------------------------------------------
# LG-12: BifrostClient validation error handling & repair retry
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_lg12_bifrost_invalid_schema_raises_validation_error_not_http_200() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": '{"decision_type": "INVALID_ENUM"}'}}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            },
        )

    client = BifrostClient(
        api_key="test-key",
        primary_model="anthropic/claude-3-5-sonnet-20241022",
        fallback_model="openai/gpt-4o",
        transport=httpx.MockTransport(handler),
    )
    with pytest.raises(BifrostValidationError):
        await client.complete_structured(prompt="plan", schema=AssessmentDecision)


@pytest.mark.asyncio
async def test_lg12_bifrost_schema_repair_retry_recovers_from_bad_json() -> None:
    attempts = {"n": 0}
    valid_json = json.dumps(
        {
            "decision_type": "OBJECTIVE_ACHIEVED",
            "rationale": "Repaired schema",
            "completion_summary": "Done",
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        attempts["n"] += 1
        body = json.loads(request.content.decode("utf-8"))
        if attempts["n"] == 1:
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"content": '{"decision_type": "OBJECTIVE_ACHIEVED"}'}}],
                    "usage": {"prompt_tokens": 10, "completion_tokens": 5},
                },
            )
        # Second attempt should include validation error feedback
        all_text = " ".join(m.get("content", "") for m in body.get("messages", []))
        assert "rationale" in all_text.lower()
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": valid_json}}],
                "usage": {"prompt_tokens": 20, "completion_tokens": 10},
            },
        )

    client = BifrostClient(
        api_key="test-key",
        primary_model="anthropic/claude-3-5-sonnet-20241022",
        fallback_model="openai/gpt-4o",
        transport=httpx.MockTransport(handler),
    )
    decision, _ = await client.complete_structured(prompt="plan", schema=AssessmentDecision)
    assert decision.decision_type == DecisionType.OBJECTIVE_ACHIEVED
    assert attempts["n"] == 2


# ---------------------------------------------------------------------------
# LG-13: max_model_calls enforcement & cancellable backoff
# ---------------------------------------------------------------------------


def test_lg13_max_model_calls_enforced_in_evaluate_completion() -> None:
    res = evaluate_completion(
        objective={"type": "find_cve", "find_cve": True},
        findings=[],
        discovered_assets=[TARGET],
        discovered_services=[{"host": TARGET, "port": 8080, "service": "http"}],
        budget={
            "iterations_used": 5,
            "max_iterations": 20,
            "model_calls_used": 40,
            "max_model_calls": 40,
        },
        cancellation={"is_cancelled": False},
        recovery={"consecutive_failures": 0, "max_consecutive_failures": 3},
    )
    assert res["is_completed"] is True
    assert res["outcome"] == "FAILED"
    assert "model call" in res["summary"].lower()


def test_lg13_backoff_sleep_exits_promptly_when_cancelled(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    import time

    slept: list[float] = []
    monkeypatch.setattr(time, "sleep", lambda s: slept.append(s))

    checks = {"n": 0}

    def cancel_after_first() -> bool:
        checks["n"] += 1
        return checks["n"] >= 2

    scope = _make_scope()
    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        cancel_check=cancel_after_first,
        simulation_mode=False,
    )
    orch._cancellable_sleep(10.0)
    # Must wake in small increments and abort far earlier than 10s
    assert sum(slept) < 2.0
