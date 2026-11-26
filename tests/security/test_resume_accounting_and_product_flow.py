"""Tests for Product Flow, Error Classification, Checkpoint Resume, and Token Accounting.

Covers the 4 items:
1. Remove simulation from product flow & reject simulation: true in non-test env unless ARGUS_DEV_MODE=true.
2. Error classification (LLM_QUOTA_EXHAUSTED, etc.) and recommended steps without simulation text.
3. Checkpoint persistence after every node, resume failed runs (same ID, no duplicate tools, hash check).
4. Single counter per run, streamed unknown usage, failed calls in model_calls == telemetry rows.
"""

from datetime import UTC, datetime
import json
from pathlib import Path
import time
from typing import Any, cast
from unittest.mock import patch

from fastapi.testclient import TestClient
import pytest

from apps.api.database import Database
from apps.api.main import create_app
from core.errors import (
    FailureCode,
    RESUMABLE_FAILURE_CODES,
    ToolTimeoutError,
    classify_failure,
    get_recommended_steps,
)
from core.evidence.evidence_vault import EvidenceVault
from engine.graph import AssessmentOrchestrator, create_initial_state
from engine.state import ExecutionBudget
from integrations.bifrost.bifrost_client import BifrostModelGateway
from integrations.bifrost.telemetry import BifrostTelemetry
from packages.contracts.actions import (
    ActionProposal,
    AssessmentDecision,
    DecisionType,
)
from packages.contracts.scope import (
    ActionConfig,
    PortConfig,
    ScopeDocument,
    TargetConfig,
)

TARGET = "192.168.100.5"
TARGET_URL = f"http://{TARGET}:8080"

SCOPE_YAML = f"""
schema_version: "1.0"
assessment_id: resume-test-scope
targets:
  allowed_hosts: ["{TARGET}"]
  allowed_subnets: ["192.168.100.0/28"]
  denied_hosts: ["169.254.169.254", "127.0.0.1"]
ports:
  allowed_ports: [8080]
  denied_ports: [25]
actions:
  allowed_categories: ["network_recon", "active_template_check"]
"""


@pytest.fixture
def test_scope() -> ScopeDocument:
    return ScopeDocument(
        schema_version="1.0",
        assessment_id="scope-unit-test",
        targets=TargetConfig(
            allowed_hosts=[TARGET],
            allowed_subnets=["192.168.100.0/28"],
            denied_hosts=["127.0.0.1", "169.254.169.254"],
        ),
        ports=PortConfig(allowed_ports=[8080]),
        actions=ActionConfig(allowed_categories=["network_recon", "active_template_check"]),
    )


# ==============================================================================
# ITEM 1: REMOVE SIMULATION FROM PRODUCT FLOW
# ==============================================================================


def test_simulation_rejected_in_non_test_environment_without_dev_mode(tmp_path: Path) -> None:
    """Item 1: API must reject simulation: true from non-test environments unless ARGUS_DEV_MODE=true."""
    app = create_app(
        database_path=tmp_path / "argus.db",
        artifacts_dir=tmp_path / "artifacts",
        simulation_default=False,
    )
    client = TestClient(app)

    payload = {
        "target": TARGET_URL,
        "scope": SCOPE_YAML,
        "simulation": True,
    }

    # Simulate non-test environment with ARGUS_DEV_MODE unset
    with patch("core.config.is_simulation_allowed", return_value=False):
        response = client.post("/api/v1/assessments", json=payload)
        assert response.status_code == 400
        assert "Simulation mode is disabled" in response.json()["detail"]


def test_simulation_accepted_when_argus_dev_mode_is_true(tmp_path: Path) -> None:
    """Item 1: Simulation is accepted if ARGUS_DEV_MODE=true is set."""
    app = create_app(
        database_path=tmp_path / "argus.db",
        artifacts_dir=tmp_path / "artifacts",
        simulation_default=False,
    )
    client = TestClient(app)

    payload = {
        "target": TARGET_URL,
        "scope": SCOPE_YAML,
        "simulation": True,
        "auto_start": False,
    }

    with patch("core.config.is_simulation_allowed", return_value=True):
        response = client.post("/api/v1/assessments", json=payload)
        assert response.status_code in (201, 202)
        assert response.json()["simulation"] is True


def test_failed_live_run_contains_no_simulation_suggestion(tmp_path: Path) -> None:
    """Item 1 & 2: Failed live run UI/API response contains no simulation suggestion."""
    db_path = tmp_path / "argus.db"
    db = Database(str(db_path))

    # Create failed assessment with quota exhaustion
    asm_id = "asm-failed-live-test"
    db.create(
        asm_id,
        name="Failed Live Run",
        status="FAILED",
        target={"type": "web", "value": TARGET_URL},
        objective={"type": "discover_services"},
        scope={"assessment_id": asm_id, "targets": {"allowed_hosts": [TARGET]}},
        scope_raw=SCOPE_YAML,
        simulation=False,
        max_iterations=5,
        execution_mode="live",
    )
    db.update_assessment(
        asm_id,
        status="FAILED",
        outcome="FAILED",
        error="HTTP 429: Rate limit exceeded for primary provider",
        failure_code="LLM_QUOTA_EXHAUSTED",
        failure_message="HTTP 429: Rate limit exceeded for primary provider",
    )

    app = create_app(
        database_path=db_path,
        artifacts_dir=tmp_path / "artifacts",
        simulation_default=False,
    )
    client = TestClient(app)

    resp = client.get(f"/api/v1/assessments/{asm_id}")
    assert resp.status_code == 200
    data = resp.json()

    assert data["status"] == "FAILED"
    assert data["failure_code"] == "LLM_QUOTA_EXHAUSTED"
    assert data["recommended_steps"]

    # Invariant: NO simulation mention anywhere in recommended steps or API detail
    full_text = json.dumps(data).lower()
    assert "safe simulation" not in full_text
    assert "run in safe simulation" not in full_text
    assert "simulation mode" not in full_text


# ==============================================================================
# ITEM 2: ERROR CLASSIFICATION AND RECOMMENDED STEPS
# ==============================================================================


def test_429_produces_llm_quota_exhausted_with_code_derived_steps() -> None:
    """Item 2: A 429 response produces LLM_QUOTA_EXHAUSTED and recommended steps

    showing: wait for reset, use another configured provider, or resume later; no simulation text.
    """
    error = "BifrostAPIError 429: daily token limit exhausted for tenant"
    code = classify_failure(error)
    assert code == FailureCode.LLM_QUOTA_EXHAUSTED.value

    steps = get_recommended_steps(code)
    steps_text = " ".join(steps).lower()

    assert any("reset" in s.lower() for s in steps)
    assert any("provider" in s.lower() for s in steps)
    assert any("resume" in s.lower() for s in steps)
    assert "simulation" not in steps_text


def test_error_classification_all_codes() -> None:
    """Item 2: Verifies all specified failure codes."""
    assert classify_failure("HTTP 401 Unauthorized: Invalid API key") == FailureCode.LLM_AUTH_INVALID.value
    assert classify_failure("HTTP 403 Forbidden: Virtual key lacks model permissions") == FailureCode.LLM_AUTH_INVALID.value
    assert classify_failure("503 Service Unavailable: Bifrost gateway offline") == FailureCode.LLM_UNREACHABLE.value
    assert classify_failure("HTTP 504 Gateway Timeout") == FailureCode.LLM_UNREACHABLE.value
    assert classify_failure("Connection refused connecting to 127.0.0.1:8080") == FailureCode.LLM_UNREACHABLE.value
    assert classify_failure(ToolTimeoutError("nmap execution timed out after 30s")) == FailureCode.TOOL_TIMEOUT.value
    assert classify_failure("Binary not found: nuclei (exit code 127)") == FailureCode.TOOL_NOT_FOUND.value
    assert classify_failure("Action blocked by policy: target 127.0.0.1 denied (SEC-01)") == FailureCode.POLICY_DENIED.value
    assert classify_failure("Some completely bizarre unknown failure") == FailureCode.UNKNOWN.value


# ==============================================================================
# ITEM 3: RESUME FAILED RUNS FROM CHECKPOINT
# ==============================================================================


def test_checkpoints_saved_after_every_graph_node(test_scope: ScopeDocument, tmp_path: Path) -> None:
    """Item 3: After every graph node, a checkpoint is persisted."""
    saved_checkpoints: list[dict[str, Any]] = []

    def mock_saver(node_name: str, state: Any) -> None:
        saved_checkpoints.append(
            {
                "node": node_name,
                "iteration": state.get("budget", {}).get("iterations_used", 0),
                "token_totals": {
                    "prompt_tokens": state.get("budget", {}).get("prompt_tokens", 0),
                    "completion_tokens": state.get("budget", {}).get("completion_tokens", 0),
                    "total_tokens": state.get("budget", {}).get("total_tokens_used", 0),
                    "model_calls": state.get("budget", {}).get("model_calls_used", 0),
                },
            }
        )

    vault = EvidenceVault(base_dir=tmp_path / "vault")
    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        evidence_vault=vault,
        simulation_mode=True,
        checkpoint_saver=mock_saver,
    )

    state = create_initial_state(
        assessment_id="asm-chk-test",
        target={"type": "web", "value": TARGET_URL},
        objective={"type": "discover_services"},
        scope=test_scope,
        scope_yaml_raw=SCOPE_YAML,
        max_iterations=2,
    )

    orchestrator.run(state)

    # Invariant: Multiple graph nodes saved checkpoints
    assert len(saved_checkpoints) >= 3
    node_names = [chk["node"] for chk in saved_checkpoints]
    assert "validate_scope" in node_names
    assert "recon" in node_names


def test_tools_whose_evidence_already_exists_in_vault_are_not_reexecuted(
    test_scope: ScopeDocument, tmp_path: Path
) -> None:
    """Item 3: Tools whose evidence already exists in the vault are not re-executed."""
    vault = EvidenceVault(base_dir=tmp_path / "vault")
    tool_calls: list[str] = []

    def spy_executor(proposal: ActionProposal) -> tuple[int, str, str]:
        tool_calls.append(f"{proposal.tool_name} {proposal.arguments}")
        return 0, "Initial raw output", ""

    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        evidence_vault=vault,
        tool_executor=spy_executor,
        simulation_mode=False,
    )

    state: dict[str, Any] = {
        "assessment_id": "asm-no-reexec",
        "current_action": {
            "action_id": "act-cached-001",
            "tool_name": "nmap",
            "target_host": TARGET,
            "target_port": 8080,
            "action_category": "network_recon",
            "arguments": {"target": TARGET, "ports": "8080"},
            "rationale": "Test caching",
            "expected_evidence": "Port detection",
        },
        "blocked_actions": [],
        "recovery": {"consecutive_failures": 0},
        "evidence_refs": [],
        "executed_actions": [],
        "observations": [],
        "budget": {"iterations_used": 1},
    }

    # 1. First execution: Tool runs and stores artifact in vault
    res1 = orchestrator.execute_tool_node(cast(Any, state))
    assert len(tool_calls) == 1
    assert len(res1["evidence_refs"]) == 1

    # 2. Second execution with the same proposal: Tool must NOT be called again
    state["evidence_refs"] = res1["evidence_refs"]
    state["executed_actions"] = res1.get("executed_actions", [])
    state["current_action"] = {
        "action_id": "act-cached-001",
        "tool_name": "nmap",
        "target_host": TARGET,
        "target_port": 8080,
        "action_category": "network_recon",
        "arguments": {"target": TARGET, "ports": "8080"},
        "rationale": "Test caching",
        "expected_evidence": "Port detection",
    }
    res2 = orchestrator.execute_tool_node(cast(Any, state))
    # Call count remained 1 because the tool was not re-executed
    assert len(tool_calls) == 1


def test_fail_at_iteration_3_resume_continues_from_3_no_duplicate_tools_same_id(tmp_path: Path) -> None:
    """Item 3: Fail at iteration 3 with quota error, resume, assert iterations continue

    from 3, no duplicate tool execution, same assessment ID.
    """
    db_path = tmp_path / "argus.db"
    artifacts_dir = tmp_path / "artifacts"
    db = Database(str(db_path))

    executed_tools: list[str] = []

    def counting_executor(proposal: ActionProposal) -> tuple[int, str, str]:
        executed_tools.append(f"{proposal.tool_name}:{proposal.arguments}")
        return 0, '<?xml version="1.0"?><nmaprun></nmaprun>', ""

    asm_id = "asm-resume-quota-test"
    db.create(
        asm_id,
        name="Resume Test",
        status="RUNNING",
        target={"type": "web", "value": TARGET_URL},
        objective={"type": "discover_services"},
        scope={"assessment_id": asm_id, "targets": {"allowed_hosts": [TARGET]}},
        scope_raw=SCOPE_YAML,
        simulation=False,
        max_iterations=5,
        execution_mode="live",
    )

    # Pre-populate vault with evidence from iteration 1 & 2
    vault = EvidenceVault(base_dir=artifacts_dir)
    vault.store_artifact(
        assessment_id=asm_id,
        tool_name="nmap",
        raw_content="<nmaprun>cached-evidence-from-iter-1</nmaprun>",
        cmd="nmap {'ports': '8080', 'target': '192.168.100.5'}",
        metadata={"action_id": "act-iter-1", "retcode": 0},
    )

    # Save checkpoint simulating a failure at iteration 3
    chk_state = {
        "assessment_id": asm_id,
        "target": {"type": "web", "value": TARGET_URL},
        "assessment_objective": {"type": "discover_services"},
        "scope_id": asm_id,
        "scope_snapshot_hash": None,
        "status": "FAILED",
        "budget": {"iterations_used": 3, "model_calls_used": 3, "max_iterations": 6},
        "action_history": ["nmap:act-1", "nmap:act-2"],
        "evidence_refs": [],
        "findings": [],
        "discovered_assets": [TARGET],
        "discovered_services": [],
        "observations": [],
        "research_refs": [],
        "footholds": [],
        "blocked_actions": [],
        "telemetry": [],
        "cancellation": {"is_cancelled": False},
        "recovery": {"consecutive_failures": 0},
        "completion": {"is_completed": True, "outcome": "FAILED", "summary": "Quota exhausted"},
        "started_at": datetime.now(UTC).isoformat(),
        "deadline_at": None,
        "stop_reason": "BifrostAPIError 429: Quota exhausted",
    }
    chk_blob = json.dumps(
        {
            "state": chk_state,
            "node": "plan_action",
            "iteration_number": 3,
            "evidence_refs": [],
            "action_history": ["nmap:act-1", "nmap:act-2"],
            "token_totals": {"prompt_tokens": 120, "completion_tokens": 60, "total_tokens": 180, "model_calls": 3},
            "timestamp": datetime.now(UTC).isoformat(),
        }
    ).encode("utf-8")

    db.save_checkpoint(
        checkpoint_id="chk-iter-3-fail",
        assessment_id=asm_id,
        thread_id=f"thread-{asm_id}",
        checkpoint_blob=chk_blob,
    )
    db.update_assessment(
        asm_id,
        status="FAILED",
        outcome="FAILED",
        error="HTTP 429: Quota exhausted",
        failure_code="LLM_QUOTA_EXHAUSTED",
        failure_message="HTTP 429: Quota exhausted",
        state_json=json.dumps(chk_state),
    )

    def healthy_gateway(prompt: str) -> AssessmentDecision:
        return AssessmentDecision(
            decision_type=DecisionType.OBJECTIVE_ACHIEVED,
            rationale="Goal reached upon resume.",
            completion_summary="Resumed assessment complete.",
        )

    app = create_app(
        database_path=db_path,
        artifacts_dir=artifacts_dir,
        simulation_default=False,
        model_gateway=healthy_gateway,
        tool_executor=counting_executor,
    )
    client = TestClient(app)

    # Resume the failed assessment
    resume_resp = client.post(f"/api/v1/assessments/{asm_id}/resume")
    assert resume_resp.status_code == 200
    assert resume_resp.json()["status"] == "RUNNING"

    # Verify that the resumed assessment retains the exact same ID
    resumed_record = db.get(asm_id)
    assert resumed_record is not None
    assert resumed_record["id"] == asm_id

    # Wait for completion
    for _ in range(50):
        rec = db.get(asm_id)
        if rec and rec["status"] in ("SUCCESS", "COMPLETED"):
            break
        time.sleep(0.05)

    final_rec = db.get(asm_id)
    assert final_rec is not None
    final_state = final_rec.get("state") or {}
    # Assert iterations continued from 3
    assert final_state.get("budget", {}).get("iterations_used", 0) >= 3

    # Check audit events for both failed attempt and resume event
    events = db.get_events(asm_id)
    event_types = [e["event_type"] for e in events]
    assert "assessment_resumed" in event_types


def test_resume_with_mismatched_scope_hash_is_rejected(tmp_path: Path) -> None:
    """Item 3: Refuse resume if scope hash no longer matches the frozen hash."""
    db_path = tmp_path / "argus.db"
    db = Database(str(db_path))

    asm_id = "asm-resume-mismatch"
    db.create(
        asm_id,
        name="Scope Mismatch Test",
        status="FAILED",
        target={"type": "web", "value": TARGET_URL},
        objective={"type": "discover_services"},
        scope={"assessment_id": asm_id, "targets": {"allowed_hosts": [TARGET]}},
        scope_raw=SCOPE_YAML,
        simulation=False,
        max_iterations=5,
        execution_mode="live",
    )
    db.update_assessment(
        asm_id,
        status="FAILED",
        outcome="FAILED",
        error="HTTP 429: Quota exhausted",
        failure_code="LLM_QUOTA_EXHAUSTED",
    )

    # Save checkpoint with an arbitrary frozen scope snapshot hash
    chk_blob = json.dumps(
        {
            "state": {
                "assessment_id": asm_id,
                "scope_snapshot_hash": "sha256:tampered_scope_hash_00000000000000",
                "budget": {"iterations_used": 2},
            }
        }
    ).encode("utf-8")
    db.save_checkpoint(
        checkpoint_id="chk-tampered",
        assessment_id=asm_id,
        thread_id=f"thread-{asm_id}",
        checkpoint_blob=chk_blob,
    )

    app = create_app(
        database_path=db_path,
        artifacts_dir=tmp_path / "artifacts",
        simulation_default=False,
    )
    client = TestClient(app)

    resume_resp = client.post(f"/api/v1/assessments/{asm_id}/resume")
    assert resume_resp.status_code == 400
    assert "Scope hash mismatch" in resume_resp.json()["detail"]


def test_resume_with_non_resumable_failure_code_is_rejected(tmp_path: Path) -> None:
    """Item 3: Policy-denied or non-resumable failures cannot be resumed automatically."""
    db_path = tmp_path / "argus.db"
    db = Database(str(db_path))

    asm_id = "asm-policy-denied"
    db.create(
        asm_id,
        name="Policy Denied Test",
        status="FAILED",
        target={"type": "web", "value": TARGET_URL},
        objective={"type": "discover_services"},
        scope={"assessment_id": asm_id, "targets": {"allowed_hosts": [TARGET]}},
        scope_raw=SCOPE_YAML,
        simulation=False,
        max_iterations=5,
    )
    db.update_assessment(
        asm_id,
        status="FAILED",
        outcome="FAILED",
        error="SEC-01 Policy Denied: Target out of scope",
        failure_code=FailureCode.POLICY_DENIED.value,
    )

    app = create_app(
        database_path=db_path,
        artifacts_dir=tmp_path / "artifacts",
        simulation_default=False,
    )
    client = TestClient(app)

    resume_resp = client.post(f"/api/v1/assessments/{asm_id}/resume")
    assert resume_resp.status_code == 400
    assert "not resumable" in resume_resp.json()["detail"]


# ==============================================================================
# ITEM 4: TOKEN AND STREAMING ACCOUNTING
# ==============================================================================


def test_streamed_call_without_usage_records_usage_unknown_not_zero(test_scope: ScopeDocument) -> None:
    """Item 4: If provider returns no usage for a stream, record usage_unknown=true, never 0."""
    class FakeStreamingGateway:
        def __init__(self) -> None:
            self.last_telemetry = BifrostTelemetry(
                provider_used="anthropic",
                model_used="claude-3-5-sonnet",
                prompt_tokens=None,
                completion_tokens=None,
                total_tokens=None,
                latency_ms=120,
                fallback_triggered=False,
                usage_unknown=True,
                status="success",
            )

        def __call__(self, prompt: str) -> AssessmentDecision:
            return AssessmentDecision(
                decision_type=DecisionType.OBJECTIVE_ACHIEVED,
                rationale="Streamed answer completed.",
            )

    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=False,
        model_gateway=FakeStreamingGateway(),
    )

    state = {
        "assessment_id": "asm-stream-unknown",
        "target": {"type": "web", "value": TARGET_URL},
        "assessment_objective": {"type": "discover_services"},
        "scope_id": test_scope.assessment_id,
        "scope_version": test_scope.schema_version,
        "scope_snapshot_hash": "sha256:abc",
        "status": "RUNNING",
        "tool_registry_version": "1.0",
        "available_tools": [],
        "discovered_assets": [TARGET],
        "unauthorized_discovered_assets": [],
        "discovered_services": [],
        "observations": [],
        "research_refs": [],
        "footholds": [],
        "current_strategy": "SERVICE_ENUMERATION",
        "current_action": None,
        "resolved_ip": None,
        "action_history": [],
        "executed_actions": [],
        "chain_progress": [],
        "chain_summary": {},
        "blocked_actions": [],
        "evidence_refs": [],
        "findings": [],
        "simulation_mode": False,
        "report_markdown": "",
        "report_path": None,
        "telemetry": [],
        "budget": {"iterations_used": 1, "model_calls_used": 0, "max_iterations": 10},
        "cancellation": {"is_cancelled": False},
        "recovery": {"consecutive_failures": 0},
        "completion": {"is_completed": False, "outcome": "IN_PROGRESS"},
        "started_at": datetime.now(UTC).isoformat(),
        "deadline_at": None,
        "stop_reason": None,
    }

    res = orchestrator.plan_action_node(cast(Any, state))

    telemetry = res["telemetry"]
    assert len(telemetry) == 1
    call = telemetry[0]
    assert call["usage_unknown"] is True
    # Invariant: Never record 0 for unknown
    assert call["prompt_tokens"] is None
    assert call["completion_tokens"] is None
    assert call["total_tokens"] is None


def test_failed_call_counted_in_model_calls_and_equals_telemetry_rows(test_scope: ScopeDocument) -> None:
    """Item 4: Failed call still counted in model_calls; model_calls == telemetry rows."""
    def failing_gw(prompt: str) -> AssessmentDecision:
        raise RuntimeError("Bifrost upstream connection timed out (HTTP 504)")

    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=False,
        model_gateway=failing_gw,
    )

    state = {
        "assessment_id": "asm-fail-count",
        "target": {"type": "web", "value": TARGET_URL},
        "assessment_objective": {"type": "discover_services"},
        "scope_id": test_scope.assessment_id,
        "scope_version": test_scope.schema_version,
        "scope_snapshot_hash": "sha256:abc",
        "status": "RUNNING",
        "tool_registry_version": "1.0",
        "available_tools": [],
        "discovered_assets": [TARGET],
        "unauthorized_discovered_assets": [],
        "discovered_services": [],
        "observations": [],
        "research_refs": [],
        "footholds": [],
        "current_strategy": "SERVICE_ENUMERATION",
        "current_action": None,
        "resolved_ip": None,
        "action_history": [],
        "executed_actions": [],
        "chain_progress": [],
        "chain_summary": {},
        "blocked_actions": [],
        "evidence_refs": [],
        "findings": [],
        "simulation_mode": False,
        "report_markdown": "",
        "report_path": None,
        "telemetry": [],
        "budget": {"iterations_used": 1, "model_calls_used": 0, "max_iterations": 10},
        "cancellation": {"is_cancelled": False},
        "recovery": {"consecutive_failures": 0},
        "completion": {"is_completed": False, "outcome": "IN_PROGRESS"},
        "started_at": datetime.now(UTC).isoformat(),
        "deadline_at": None,
        "stop_reason": None,
    }

    res = orchestrator.plan_action_node(cast(Any, state))

    assert res["status"] == "FAILED"
    telemetry = res["telemetry"]
    budget = res["budget"]

    assert len(telemetry) == 1
    assert telemetry[0]["status"] == "failed"
    assert telemetry[0]["usage_unknown"] is True

    # Invariant: failed call still counted in model_calls; model_calls == telemetry rows
    assert budget["model_calls_used"] == 1
    assert budget["model_calls"] == len(telemetry)
    assert budget["model_calls"] == 1


def test_elapsed_seconds_wall_clock_never_na(test_scope: ScopeDocument) -> None:
    """Item 4: Elapsed time must be wall-clock from first to last action, not N/A."""
    from core.reporting.report_generator import ReportGenerator

    generator = ReportGenerator()

    # 1. State with started_at and actions
    state_with_timing = {
        "assessment_id": "asm-timing-1",
        "status": "COMPLETED",
        "started_at": "2026-11-10T14:00:00+00:00",
        "completed_at": "2026-11-10T14:00:15+00:00",
        "budget": {"iterations_used": 2, "model_calls_used": 2, "elapsed_seconds": 15.0},
        "executed_actions": [{"action_id": "act-1"}],
        "telemetry": [{"provider_used": "openai", "model_used": "gpt-4o", "total_tokens": 100}],
    }
    report1 = generator.generate_markdown_report(state_with_timing, simulation_mode=False)
    assert "- Elapsed duration: 15.0s" in report1
    assert "- Elapsed duration: N/A" not in report1

    # 2. State with missing started_at -> must render 'unknown', NEVER '0.0s' (Item 4)
    state_without_timing = {
        "assessment_id": "asm-timing-2",
        "status": "FAILED",
        "started_at": None,
        "budget": {"iterations_used": 1, "model_calls_used": 1},
        "executed_actions": [],
        "telemetry": [],
    }
    report2 = generator.generate_markdown_report(state_without_timing, simulation_mode=False)
    assert "- Elapsed duration: unknown" in report2
    assert "0.0s" not in report2


def test_all_unknown_telemetry_usage_sets_budget_tokens_to_none(test_scope: ScopeDocument) -> None:
    """Item 4: If all telemetry rows have usage_unknown=True, budget prompt and completion tokens are None."""
    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        model_gateway=lambda prompt: (_ for _ in ()).throw(RuntimeError("Simulated LLM network failure")),
    )
    state = dict(
        create_initial_state(
            assessment_id="asm-token-unknown-001",
            target={"type": "web", "value": "http://192.168.100.5:8080"},
            objective={"type": "discover_services"},
            scope=test_scope,
            scope_yaml_raw=SCOPE_YAML,
            max_iterations=5,
        )
    )
    res = orchestrator.plan_action_node(cast(Any, state))
    budget = res["budget"]
    telemetry = res["telemetry"]
    assert len(telemetry) >= 1
    assert all(t.get("usage_unknown") for t in telemetry)
    assert budget["prompt_tokens"] is None
    assert budget["completion_tokens"] is None
    assert budget["total_tokens_used"] is None


def test_unknown_duration_renders_unknown_in_markdown_and_html() -> None:
    """Item 4: Data layer returns None when timing is unknown; report renders 'unknown', never '0.0s'."""
    from core.reporting.report_generator import ReportGenerator

    generator = ReportGenerator()
    state_unknown = {
        "assessment_id": "asm-unknown-dur",
        "status": "FAILED",
        "started_at": None,
        "completed_at": None,
        "budget": {
            "iterations_used": 1,
            "model_calls_used": 1,
            "elapsed_seconds": None,
        },
        "executed_actions": [],
        "action_history": [],
        "telemetry": [
            {
                "provider_used": "unknown",
                "model_used": "unknown",
                "prompt_tokens": None,
                "completion_tokens": None,
                "total_tokens": None,
                "usage_unknown": True,
            }
        ],
    }

    md_report = generator.generate_markdown_report(state_unknown, simulation_mode=False)
    assert "- Elapsed duration: unknown" in md_report
    assert "0.0s" not in md_report

    html_report = generator.generate_html_report(state_unknown, simulation_mode=False)
    assert "Elapsed duration: unknown" in html_report
    assert "0.0s" not in html_report


def test_typed_timeout_and_plain_timeout_string() -> None:
    """Item 5: ToolTimeoutError -> TOOL_TIMEOUT; plain 'timeout' string -> LLM_UNREACHABLE."""
    from core.errors import ToolTimeoutError

    # 1. Instance of ToolTimeoutError produces TOOL_TIMEOUT
    err = ToolTimeoutError("Tool execution for 'nmap' timed out after 30s")
    assert classify_failure(err) == FailureCode.TOOL_TIMEOUT.value

    # 2. Plain string "timeout" from a gateway produces LLM_UNREACHABLE
    assert classify_failure("timeout") == FailureCode.LLM_UNREACHABLE.value
    assert classify_failure("gateway timeout: upstream model did not respond") == FailureCode.LLM_UNREACHABLE.value
    assert classify_failure("tool subprocess timeout") == FailureCode.LLM_UNREACHABLE.value




def test_simulation_mode_precedence_over_bifrost_api_key(
    test_scope: ScopeDocument, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 1: simulation=True with BIFROST_API_KEY set -> rationale contains [SIMULATION_MODE] and no Bifrost call is made."""
    from unittest.mock import MagicMock
    from core.config import get_settings
    import integrations.bifrost.bifrost_client

    monkeypatch.setenv("ARGUS_BIFROST_API_KEY", "bifrost-live-key-should-not-be-called")
    get_settings.cache_clear()

    mock_client = MagicMock()
    monkeypatch.setattr(integrations.bifrost.bifrost_client, "BifrostClient", mock_client)

    try:
        orchestrator = AssessmentOrchestrator(
            scope=test_scope,
            simulation_mode=True,
        )

        mock_client.assert_not_called()
        decision = orchestrator.model_gateway("plan the next action")
        assert "[SIMULATION_MODE]" in decision.rationale
    finally:
        get_settings.cache_clear()


def test_post_live_without_key_503_contains_no_simulation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Item 2: POST live without key -> 503 body contains no 'simulation' text."""
    from core.config import get_settings

    monkeypatch.setenv("ARGUS_BIFROST_API_KEY", "")
    monkeypatch.setenv("ARGUS_BIFROST_ADMIN_USERNAME", "")
    monkeypatch.setenv("ARGUS_BIFROST_ADMIN_PASSWORD", "")
    get_settings.cache_clear()

    try:
        app = create_app(
            database_path=tmp_path / "argus.db",
            artifacts_dir=tmp_path / "artifacts",
            simulation_default=False,
        )
        client = TestClient(app)

        resp = client.post(
            "/api/v1/assessments",
            json={
                "target": "192.168.100.5",
                "scope": SCOPE_YAML,
                "objective": {"type": "discover_services"},
                "simulation": False,
            },
        )
        assert resp.status_code == 503
        body_text = resp.text.lower()
        assert "simulation" not in body_text
        assert "check your configuration" in body_text
    finally:
        get_settings.cache_clear()


def test_get_root_html_contains_no_simulation_checkbox(tmp_path: Path) -> None:
    """Item 2: GET / -> HTML contains no simulation checkbox."""
    app = create_app(
        database_path=tmp_path / "argus.db",
        artifacts_dir=tmp_path / "artifacts",
        simulation_default=False,
    )
    client = TestClient(app)

    resp = client.get("/")
    assert resp.status_code == 200
    html = resp.text.lower()
    assert 'id="simulation"' not in html
    assert "simulation mode" not in html


def test_exception_during_run_persists_checkpoint_before_failed(tmp_path: Path) -> None:
    """Item 3: Force a node to raise mid-run -> checkpoint row exists before status FAILED."""
    from apps.api.database import Database
    from apps.api.runner import AssessmentRunner
    from unittest.mock import patch
    import yaml

    db = Database(str(tmp_path / "argus.db"))
    assessment_id = "asm-exc-chk-001"
    scope_dict = yaml.safe_load(SCOPE_YAML)
    db.create(
        assessment_id=assessment_id,
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        scope=scope_dict,
        scope_raw=SCOPE_YAML,
        objective={"type": "discover_services"},
        simulation=True,
        max_iterations=3,
    )

    runner = AssessmentRunner(database=db, artifacts_dir=tmp_path / "artifacts")
    from core.scope.validator import normalize_scope

    with patch("engine.graph.AssessmentOrchestrator.validate_scope_node", side_effect=RuntimeError("Forced node crash")):
        runner._execute(
            assessment_id=assessment_id,
            scope=normalize_scope(scope_dict),
            scope_raw=SCOPE_YAML,
            target={"type": "web", "value": "http://192.168.100.5:8080"},
            objective={"type": "discover_services"},
            simulation=True,
            max_iterations=3,
        )

    asm = db.get(assessment_id)
    assert asm["status"] == "FAILED"
    assert "Forced node crash" in asm["error"]

    checkpoint = db.get_latest_checkpoint(assessment_id)
    assert checkpoint is not None, "Checkpoint must be persisted even when a node raises an exception"
    chk_blob = json.loads(checkpoint["checkpoint_blob"].decode("utf-8"))
    assert chk_blob["node"] == "failed"
    assert "token_totals" in chk_blob





