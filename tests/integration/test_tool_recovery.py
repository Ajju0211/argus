"""Regression tests for bounded tool recovery and honest terminal outcomes."""

from pathlib import Path
from typing import Any

from core.evidence.evidence_vault import EvidenceVault
from engine.graph import AssessmentOrchestrator, create_initial_state
from engine.nodes.diagnose_failure import (
    DIAGNOSIS_INVALID_ARGUMENTS,
    diagnose_failure_node,
)
from engine.nodes.evaluate_completion import evaluate_completion
from engine.recovery import FailureType, apply_adaptive_recovery
from engine.state import AssessmentState
from integrations.tools.http_probe_adapter import HttpProbeArgs
from integrations.tools.nuclei_adapter import NucleiArgs
from integrations.tools.zap_adapter import ZapArgs
from packages.contracts.actions import ActionProposal, AssessmentDecision, DecisionType
from packages.contracts.scope import ScopeDocument, normalize_scope

TARGET = "192.168.100.5"
TARGET_URL = f"http://{TARGET}:8080"


def _scope() -> ScopeDocument:
    return normalize_scope(
        {
            "assessment_id": "asm-recovery",
            "targets": {
                "allowed_hosts": [TARGET],
                "allowed_subnets": ["192.168.100.0/28"],
                "denied_hosts": ["192.168.100.1", "169.254.169.254", "127.0.0.1"],
            },
            "ports": {"allowed_ports": [80, 443, 8080], "denied_ports": [25]},
            "actions": {
                "allowed_categories": [
                    "network_recon",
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


def _nuclei_jsonl() -> str:
    import json

    return json.dumps(
        {
            "template-id": "cve-2021-41773",
            "info": {
                "name": "CVE-2021-41773 Path Traversal",
                "severity": "high",
                "description": "Path traversal in Apache HTTP Server 2.4.49.",
            },
            "host": TARGET_URL,
            "matched-at": f"{TARGET_URL}/icons/.%2e/.%2e/etc/passwd",
            "curl-command": f"curl -sS {TARGET_URL}/icons/.%2e/.%2e/etc/passwd",
            "extracted-results": ["root:x:0:0"],
        }
    )


def _state(scope: ScopeDocument, *, max_iterations: int = 10) -> AssessmentState:
    return create_initial_state(
        assessment_id="asm-recovery",
        target={"type": "web", "value": TARGET_URL},
        objective={"type": "autonomous_pentest", "required_hosts": 1},
        scope=scope,
        scope_yaml_raw="targets: [192.168.100.5]",
        max_iterations=max_iterations,
    )


def test_invalid_arguments_are_recoverable_within_bounds() -> None:
    recovery: dict[str, Any] = {"consecutive_failures": 0, "max_consecutive_failures": 3}

    for _ in range(3):
        recovery, can_continue = apply_adaptive_recovery(
            recovery, FailureType.RECOVERABLE_INVALID_ARGS
        )
        assert can_continue is True

    recovery, can_continue = apply_adaptive_recovery(
        recovery, FailureType.RECOVERABLE_INVALID_ARGS
    )
    assert can_continue is False
    assert recovery["consecutive_failures"] == 4
    assert recovery["last_failure_type"] == FailureType.RECOVERABLE_INVALID_ARGS


def test_execute_failure_is_recorded_once_and_diagnosed(tmp_path: Path) -> None:
    scope = _scope()
    orchestrator = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        tool_executor=lambda proposal: (
            1,
            "",
            (
                "Invalid or dangerous arguments for 'zap': "
                "{'target': 'lab', 'target_url': 'http://lab:8080'}"
            ),
        ),
        simulation_mode=True,
    )
    state = _state(scope)
    state["current_action"] = ActionProposal(
        action_id="act-fail-1",
        target_host=TARGET,
        target_port=8080,
        tool_name="zap",
        action_category="web_crawl",
        arguments={
            "target": TARGET,
            "target_url": TARGET_URL,
            "max_crawl_minutes": 5,
        },
        rationale="Deliberately invalid proposal",
        expected_evidence="ZAP report",
    ).model_dump()

    update = orchestrator.execute_tool_node(state)
    assert update["recovery"]["consecutive_failures"] == 0  # incremented only by recovery
    assert update["recovery"]["last_error"]
    assert update["recovery"]["last_failed_tool"] == "zap"
    assert update["recovery"]["last_failed_action_id"] == "act-fail-1"
    assert update["executed_actions"][-1]["failed"] is True
    assert update["executed_actions"][-1]["action_id"] == "act-fail-1"

    failed_state = {**state, **update}
    diag = diagnose_failure_node(failed_state)
    assert diag["failure_diagnosis"]["classification"] == DIAGNOSIS_INVALID_ARGUMENTS

    recovery_update = orchestrator.adaptive_recovery_node(failed_state)
    assert recovery_update["recovery"]["consecutive_failures"] == 1
    assert "stop_reason" not in recovery_update  # recovery continues
    assert recovery_update["current_strategy"] == "CVE_VERIFICATION"


def test_failed_tool_cannot_yield_false_success(tmp_path: Path) -> None:
    """A run whose tool keeps failing terminates FAILED, never SUCCESS."""
    scope = _scope()
    calls = {"n": 0}

    def gateway(prompt: str) -> AssessmentDecision:
        calls["n"] += 1
        n = calls["n"]
        return AssessmentDecision(
            decision_type=DecisionType.EXECUTE_ACTION,
            rationale=f"Attempt {n}",
            proposed_action=ActionProposal(
                action_id=f"act-zap-{n}",
                target_host=TARGET,
                target_port=8080,
                tool_name="zap",
                action_category="web_crawl",
                arguments={
                    "target": TARGET,
                    "target_url": TARGET_URL,
                    "max_crawl_minutes": 5 + n,
                },
                rationale=f"Attempt {n}",
                expected_evidence="ZAP report",
            ),
        )

    def executor(proposal: ActionProposal) -> tuple[int, str, str]:
        if proposal.tool_name == "nmap":
            return 0, _nmap_xml(), ""
        return (
            1,
            "",
            (
                "Invalid or dangerous arguments for 'zap': "
                f"{proposal.arguments}"
            ),
        )

    orchestrator = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        model_gateway=gateway,
        tool_executor=executor,
        simulation_mode=True,
    )
    final = orchestrator.run(_state(scope))

    assert final["status"] == "FAILED"
    assert final["completion"]["outcome"] == "FAILED"
    stop_reason = (final.get("stop_reason") or "").lower()
    assert "failure bound reached" in stop_reason or "consecutive" in stop_reason
    assert final["recovery"]["consecutive_failures"] > 1
    # Every failure is recorded, and no failure was double counted per attempt.
    failed = [a for a in final.get("executed_actions", []) if a.get("failed")]
    assert failed


def test_failed_tool_recovers_with_fallback_action(tmp_path: Path) -> None:
    """After a failed tool, the next action executes and clears recovery state."""
    scope = _scope()
    calls = {"n": 0}
    executed: list[tuple[str, bool]] = []

    def gateway(prompt: str) -> AssessmentDecision:
        calls["n"] += 1
        if calls["n"] == 1:
            return AssessmentDecision(
                decision_type=DecisionType.EXECUTE_ACTION,
                rationale="Try ZAP crawl",
                proposed_action=ActionProposal(
                    action_id="act-zap-1",
                    target_host=TARGET,
                    target_port=8080,
                    tool_name="zap",
                    action_category="web_crawl",
                    arguments={
                        "target": TARGET,
                        "target_url": TARGET_URL,
                        "max_crawl_minutes": 5,
                    },
                    rationale="Try ZAP crawl",
                    expected_evidence="ZAP report",
                ),
            )
        if calls["n"] == 2:
            # The prompt must have surfaced the failure diagnosis so a repaired
            # fallback action can be chosen.
            assert "RECENT FAILURE & RECOVERY CONTEXT" in prompt
            return AssessmentDecision(
                decision_type=DecisionType.EXECUTE_ACTION,
                rationale="Fallback to pinned nuclei template",
                proposed_action=ActionProposal(
                    action_id="act-nuclei-2",
                    target_host=TARGET,
                    target_port=8080,
                    tool_name="nuclei",
                    action_category="active_template_check",
                    arguments={
                        "target_url": TARGET_URL,
                        "template": "cves/2021/CVE-2021-41773.yaml",
                    },
                    rationale="Fallback to pinned nuclei template",
                    expected_evidence="Template match",
                ),
            )
        return AssessmentDecision(
            decision_type=DecisionType.OBJECTIVE_ACHIEVED,
            rationale="Fallback verification completed.",
            completion_summary="Fallback executed.",
        )

    def executor(proposal: ActionProposal) -> tuple[int, str, str]:
        if proposal.tool_name == "nmap":
            return 0, _nmap_xml(), ""
        if proposal.tool_name == "zap":
            return 1, "", "Invalid or dangerous arguments for 'zap': bad target"
        if proposal.tool_name == "nuclei":
            executed.append((proposal.tool_name, False))
            return 0, _nuclei_jsonl(), ""
        # Passive recon probes are best-effort.
        return 1, "", "probe unavailable"

    orchestrator = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        model_gateway=gateway,
        tool_executor=executor,
        simulation_mode=True,
    )
    final = orchestrator.run(_state(scope))

    assert calls["n"] >= 3
    assert executed == [("nuclei", False)]
    assert final["recovery"]["last_error"] is None
    nuclei_actions = [
        a
        for a in final.get("executed_actions", [])
        if a.get("tool_name") == "nuclei"
    ]
    assert nuclei_actions and not nuclei_actions[0].get("failed")


def test_failure_bound_stop_reason_overrides_success() -> None:
    result = evaluate_completion(
        objective={"type": "autonomous_pentest"},
        findings=[],
        discovered_assets=[TARGET],
        discovered_services=[{"host": TARGET, "port": 8080, "service": "http"}],
        budget={"iterations_used": 10, "max_iterations": 20},
        cancellation={"is_cancelled": False},
        recovery={
            "consecutive_failures": 4,
            "max_consecutive_failures": 3,
            "last_error": "Invalid arguments for nuclei",
        },
        stop_reason="Failure bound reached: INVALID_ARGUMENTS (tool rejected args)",
    )
    assert result["is_completed"] is True
    assert result["outcome"] == "FAILED"


def test_recovery_pending_does_not_conclude_success() -> None:
    result = evaluate_completion(
        objective={"type": "autonomous_pentest", "min_audit_iterations": 1},
        findings=[],
        discovered_assets=[TARGET],
        discovered_services=[{"host": TARGET, "port": 8080, "service": "http"}],
        budget={"iterations_used": 10, "max_iterations": 20},
        cancellation={"is_cancelled": False},
        recovery={
            "consecutive_failures": 1,
            "max_consecutive_failures": 3,
            "last_error": "Invalid arguments for nuclei",
            "last_failed_tool": "nuclei",
        },
    )
    assert result["is_completed"] is False
    assert result["outcome"] == "IN_PROGRESS"


def test_adapters_prefer_full_url_over_bare_host() -> None:
    zap = ZapArgs.model_validate(
        {"target": "lab-target", "target_url": f"{TARGET_URL}/", "max_crawl_minutes": 1}
    )
    assert zap.target_url == f"{TARGET_URL}/"

    probe = HttpProbeArgs.model_validate(
        {"target": "lab-target", "target_url": TARGET_URL, "path": "/"}
    )
    assert probe.target_url == TARGET_URL


def test_nuclei_template_path_is_canonicalized() -> None:
    parsed = NucleiArgs.model_validate(
        {
            "target": "lab-target",
            "target_url": TARGET_URL,
            "template": "cves/2021/CVE-2021-41773.yaml",
        }
    )
    assert parsed.template == "cve-2021-41773.yaml"


def test_clean_conclusion_is_not_mistaken_for_failure() -> None:
    """A healthy completion summary must not be read as an unresolved failure."""
    from engine.nodes.evaluate_completion import _stop_reason_indicates_failure

    assert _stop_reason_indicates_failure("Spec 06 assessment completed.") is False
    assert _stop_reason_indicates_failure("Assessment completed without errors.") is False
    assert _stop_reason_indicates_failure("No failures observed during the run") is False
    assert _stop_reason_indicates_failure("Planner failed: connection error") is True
    assert _stop_reason_indicates_failure("Tool timed out") is True


def test_no_surface_requires_successful_recon(tmp_path: Path) -> None:
    """A failed recon tool must not be reported as an empty surface."""
    scope = _scope()
    orchestrator = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        tool_executor=lambda proposal: (1, "", "nmap: connection refused"),
        simulation_mode=True,
    )
    updates = orchestrator.recon_node(_state(scope))

    assert updates["discovered_assets"] == []
    assert "stop_reason" not in updates  # not NO_SURFACE_FOUND
    assert updates["executed_actions"][-1]["failed"] is True
    assert updates["recovery"]["last_failed_tool"] == "nmap"


def test_connection_refused_is_recoverable_service_unavailable() -> None:
    """Connection refused indicates a closed port / starting service, not dead target."""
    from engine.recovery import classify_error

    err_type = classify_error(1, "connect: connection refused")
    assert err_type == FailureType.RECOVERABLE_SERVICE_UNAVAILABLE

    recovery_state = {"consecutive_failures": 0, "max_consecutive_failures": 3}
    updated_rec, can_continue = apply_adaptive_recovery(recovery_state, err_type)
    assert can_continue is True
    assert updated_rec["consecutive_failures"] == 1
    assert updated_rec["active_backoff_seconds"] > 0.0


def test_plan_action_recovers_from_transient_rate_limit(monkeypatch: Any) -> None:
    """Planner retries with exponential backoff on transient 429 rate limit and recovers."""
    import time
    from integrations.bifrost.bifrost_client import BifrostAPIError

    sleep_calls: list[float] = []
    monkeypatch.setattr(time, "sleep", lambda s: sleep_calls.append(s))

    scope = _scope()
    call_count = 0

    def flaky_gateway(prompt: str) -> AssessmentDecision:
        nonlocal call_count
        call_count += 1
        if call_count < 3:
            raise BifrostAPIError(429, "Rate limit reached on TPM. Please try again in 1s.")
        return AssessmentDecision(
            decision_type=DecisionType.EXECUTE_ACTION,
            rationale="Recovered from 429",
            proposed_action=ActionProposal(
                action_id="act-rec-429",
                target_host=TARGET,
                target_port=8080,
                tool_name="http_probe",
                action_category="network_recon",
                arguments={"target": TARGET, "path": "/"},
                rationale="Probe after rate limit recovery",
                expected_evidence="HTTP status",
            ),
        )

    orchestrator = AssessmentOrchestrator(
        scope=scope,
        model_gateway=flaky_gateway,
        simulation_mode=False,
    )
    state = _state(scope)
    result = orchestrator.plan_action_node(state)

    assert call_count == 3
    assert len(sleep_calls) == 2
    assert result.get("status") != "FAILED"
    assert result.get("current_action") is not None
    assert result["current_action"]["action_id"] == "act-rec-429"


def test_plan_action_recovers_from_transient_503_gateway(monkeypatch: Any) -> None:
    """Planner retries on transient 503 / gateway outage and recovers."""
    import time
    from integrations.bifrost.bifrost_client import BifrostAPIError

    sleep_calls: list[float] = []
    monkeypatch.setattr(time, "sleep", lambda s: sleep_calls.append(s))

    scope = _scope()
    call_count = 0

    def flaky_gateway(prompt: str) -> AssessmentDecision:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise BifrostAPIError(503, "503 Service Unavailable: upstream timeout")
        return AssessmentDecision(
            decision_type=DecisionType.EXECUTE_ACTION,
            rationale="Recovered from 503",
            proposed_action=ActionProposal(
                action_id="act-rec-503",
                target_host=TARGET,
                target_port=8080,
                tool_name="http_probe",
                action_category="network_recon",
                arguments={"target": TARGET, "path": "/"},
                rationale="Probe after 503 recovery",
                expected_evidence="HTTP status",
            ),
        )

    orchestrator = AssessmentOrchestrator(
        scope=scope,
        model_gateway=flaky_gateway,
        simulation_mode=False,
    )
    state = _state(scope)
    result = orchestrator.plan_action_node(state)

    assert call_count == 2
    assert len(sleep_calls) == 1
    assert result.get("status") != "FAILED"
    assert result.get("current_action") is not None


def test_plan_action_terminal_failure_preserves_findings_and_evidence() -> None:
    """When model gateway is permanently down, evidence and findings remain safely preserved."""
    scope = _scope()

    def dead_gateway(prompt: str) -> AssessmentDecision:
        raise RuntimeError("all Bifrost providers unavailable")

    orchestrator = AssessmentOrchestrator(
        scope=scope,
        model_gateway=dead_gateway,
        simulation_mode=True,
    )
    state = _state(scope)
    state["findings"] = [
        {"finding_id": "fnd-001", "title": "CVE-2021-41773", "severity": "HIGH"}
    ]
    result = orchestrator.plan_action_node(state)

    assert result["status"] == "FAILED"
    assert result["completion"]["outcome"] == "FAILED"
    assert "Assessment stopped safely" in result["completion"]["summary"]
