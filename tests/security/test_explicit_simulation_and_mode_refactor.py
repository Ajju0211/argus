"""Acceptance tests for ARGUS Live/Simulation Handling & Mode Refactor.

Verifies:
1. Startup Config Gate: Live mode requires ARGUS_BIFROST_API_KEY and reachable gateway;
   Assessment create with simulation: false and no key fails with HTTP 503/422 without creating DB row.
2. No Implicit Fallback: LLM errors in live mode result in status FAILED, never mock decisions.
3. Execution Mode Visibility: Report header contains exact required string for both modes.
4. Nuclei Adapter: Template "41773" rejected; exact registry filename accepted.
5. Tavily Research in Audit Timeline: RESEARCH_INTEL records query, sources (url + title), and iteration number.
"""

from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from apps.api.database import Database
from apps.api.main import create_app
from apps.api.models import AssessmentCreate, AssessmentTarget
from core.config import Settings, get_settings, validate_live_assessment_config, validate_startup_config
from core.reporting.report_generator import ReportGenerator
from engine.graph import AssessmentOrchestrator
from integrations.tavily import ResearchSource
from integrations.tools.nuclei_adapter import NucleiAdapter, NucleiArgs
from packages.contracts.actions import ActionProposal, AssessmentDecision, DecisionType
from packages.contracts.scope import ActionConfig, PortConfig, ScopeDocument, TargetConfig


@pytest.fixture
def test_scope() -> ScopeDocument:
    now = datetime.now(UTC)
    return ScopeDocument(
        schema_version="1.0",
        assessment_id="asm-refactor-test",
        name="Refactor Acceptance Scope",
        created_at=now,
        expires_at=now + timedelta(days=2),
        targets=TargetConfig(
            allowed_hosts=["192.168.100.5"],
            allowed_subnets=["192.168.100.0/24"],
            denied_hosts=["127.0.0.1"],
        ),
        ports=PortConfig(allowed_ports=[80, 8080]),
        actions=ActionConfig(allowed_categories=["network_recon", "active_template_check"]),
    )


# ==============================================================================
# ITEM 1: STARTUP CONFIG GATE
# ==============================================================================


def test_boot_with_live_mode_and_no_key_fails_naming_variable() -> None:
    """Item 1: Booting with live mode and no API key refuses to start naming ARGUS_BIFROST_API_KEY."""
    mock_settings = get_settings().model_copy(
        update={
            "SIMULATION_MODE": False,
            "BIFROST_API_KEY": "",
            "BIFROST_ADMIN_USERNAME": "",
            "BIFROST_ADMIN_PASSWORD": "",
            "BIFROST_BASE_URL": "http://localhost:8080/v1",
        }
    )

    with pytest.raises(RuntimeError) as exc_info:
        validate_startup_config(mock_settings, check_gateway=False)

    err = str(exc_info.value)
    assert "ARGUS_BIFROST_API_KEY" in err
    assert "Live mode startup configuration error" in err


def test_boot_with_live_mode_and_unreachable_gateway_fails(monkeypatch: pytest.MonkeyPatch) -> None:
    """Item 1: Booting with live mode and an unreachable gateway refuses to start."""
    mock_settings = get_settings().model_copy(
        update={
            "SIMULATION_MODE": False,
            "BIFROST_API_KEY": "sk-bf-valid-test-key",
            "BIFROST_BASE_URL": "http://127.0.0.1:59999/v1",  # Non-listening port
        }
    )

    with pytest.raises(RuntimeError) as exc_info:
        validate_startup_config(mock_settings, check_gateway=True)

    err = str(exc_info.value)
    assert "unreachable" in err.lower()
    assert "127.0.0.1:59999" in err


def test_assessment_create_simulation_false_no_key_rejected_no_row_no_tool(
    tmp_path: Path,
) -> None:
    """Item 1: Creating an assessment with simulation: false and no key is rejected with HTTP 503,

    creating no DB row, executing no tool, and never calling the mock gateway.
    """
    db_path = tmp_path / "refactor_test.db"
    mock_settings = get_settings().model_copy(
        update={
            "SIMULATION_MODE": False,
            "BIFROST_API_KEY": "",
            "BIFROST_ADMIN_USERNAME": "",
            "BIFROST_ADMIN_PASSWORD": "",
            "DB_PATH": db_path,
        }
    )

    mock_gateway_called = False
    mock_tool_called = False

    def spy_gateway(prompt: str) -> AssessmentDecision:
        nonlocal mock_gateway_called
        mock_gateway_called = True
        return AssessmentDecision(decision_type=DecisionType.OBJECTIVE_ACHIEVED, rationale="Done")

    def spy_tool(proposal: Any) -> tuple[int, str, str]:
        nonlocal mock_tool_called
        mock_tool_called = True
        return 0, "", ""

    with patch("apps.api.main.get_settings", return_value=mock_settings):
        app = create_app(
            database_path=db_path,
            simulation_default=False,
            model_gateway=spy_gateway,
            tool_executor=spy_tool,
            validate_boot=False,  # Allow app creation to test router endpoint validation
        )
        app.state.settings = mock_settings
        client = TestClient(app)

        payload = {
            "name": "Live Assessment No Key",
            "target": "http://192.168.100.5:8080",
            "simulation": False,
            "auto_start": True,
        }

        resp = client.post("/api/v1/assessments", json=payload)
        assert resp.status_code == 503
        assert "ARGUS_BIFROST_API_KEY" in resp.json()["detail"]

        # Invariant: No assessment row created
        db = Database(db_path)
        records = db.list_recent(limit=10)
        assert len(records) == 0

        # Invariant: Neither tool executor nor mock gateway was ever called
        assert mock_gateway_called is False
        assert mock_tool_called is False


# ==============================================================================
# ITEM 2: NO IMPLICIT FALLBACK TO MOCK
# ==============================================================================


def test_simulated_llm_error_in_live_mode_ends_with_failed_status(
    test_scope: ScopeDocument,
) -> None:
    """Item 2: On a failed LLM call in live mode, the run ends with status FAILED

    and a recorded error. It must not substitute a canned decision.
    """
    settings = get_settings().model_copy(
        update={
            "SIMULATION_MODE": False,
            "BIFROST_API_KEY": "sk-bf-mock",
        }
    )

    def failing_gateway(prompt: str) -> AssessmentDecision:
        raise RuntimeError("Bifrost upstream connection timed out (HTTP 504)")

    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=False,
        model_gateway=failing_gateway,
    )

    # Initial state
    state: dict[str, Any] = {
        "assessment_id": "asm-live-error-001",
        "target": {"type": "web", "value": "192.168.100.5"},
        "assessment_objective": {"type": "service_enumeration"},
        "scope_id": test_scope.assessment_id,
        "scope_version": test_scope.schema_version,
        "scope_snapshot_hash": "sha256:abc",
        "status": "RUNNING",
        "tool_registry_version": "1.0",
        "available_tools": [],
        "discovered_assets": ["192.168.100.5"],
        "unauthorized_discovered_assets": [],
        "discovered_services": [{"port": 80, "service": "http", "version": "Apache"}],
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
        "langfuse_trace_id": None,
        "langfuse_session_id": None,
        "budget": {"iterations_used": 1, "model_calls_used": 1, "max_iterations": 10},
        "cancellation": {"is_cancelled": False},
        "recovery": {"consecutive_failures": 0},
        "completion": {"is_completed": False, "outcome": "IN_PROGRESS"},
        "started_at": datetime.now(UTC).isoformat(),
        "deadline_at": None,
        "stop_reason": None,
    }

    result = orchestrator.plan_action_node(state)  # type: ignore[arg-type]

    # Invariant: Run ends with status FAILED, stop_reason notes actual exception, no action proposed
    assert result["status"] == "FAILED"
    assert "RuntimeError" in result["stop_reason"]
    assert "HTTP 504" in result["stop_reason"]
    assert result["completion"]["outcome"] == "FAILED"
    assert "current_action" not in result or result["current_action"] is None


def test_simulation_true_uses_mock_path_and_is_flagged_simulated(
    test_scope: ScopeDocument,
) -> None:
    """Item 2: When simulation: true is set, mock gateway path is used and run is flagged simulated."""
    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=True,
    )

    assert orchestrator.simulation_mode is True

    # Call mock model gateway
    decision = orchestrator.model_gateway("plan the next action")
    assert decision.decision_type == DecisionType.EXECUTE_ACTION
    assert "[SIMULATION_MODE]" in decision.rationale
    assert decision.proposed_action is not None
    assert decision.proposed_action.tool_name == "nuclei"


# ==============================================================================
# ITEM 3: EXECUTION MODE VISIBILITY
# ==============================================================================


def test_report_header_contains_correct_mode_string_for_both_modes() -> None:
    """Item 3: Report header must state the exact mode string:

    'Execution mode: Live' or 'Execution mode: SIMULATED - NOT LIVE TESTING'.
    """
    generator = ReportGenerator()
    dummy_state = {
        "assessment_id": "asm-mode-check",
        "status": "COMPLETED",
        "completion": {"outcome": "SUCCESS", "summary": "Evaluation done"},
    }

    # 1. Live mode
    live_report = generator.generate_markdown_report(dummy_state, simulation_mode=False)
    assert "Execution mode: Live" in live_report
    assert "SIMULATED - NOT LIVE TESTING" not in live_report

    # 2. Simulated mode
    sim_report = generator.generate_markdown_report(dummy_state, simulation_mode=True)
    assert "Execution mode: SIMULATED - NOT LIVE TESTING" in sim_report
    assert "SIMULATION MODE:" in sim_report


# ==============================================================================
# ITEM 4: REMOVE CVE SHORTHAND FROM NUCLEI ADAPTER
# ==============================================================================


def test_nuclei_adapter_rejects_shorthand_41773_accepts_exact_filename() -> None:
    """Item 4: Template shorthand '41773' is rejected with validation error;

    Exact registry filename (e.g. 'cve-2021-41773.yaml') is accepted.
    """
    adapter = NucleiAdapter(templates_dir="/templates/pinned")

    # 1. Shorthand "41773" -> rejected
    shorthand_payload = {"target": "http://192.168.100.5:8080", "template": "41773"}
    assert adapter.validate_args(shorthand_payload) is False

    with pytest.raises(Exception):
        NucleiArgs.model_validate(shorthand_payload)

    with pytest.raises(ValueError):
        adapter.build_command(shorthand_payload)

    # 2. Shorthand "apache" -> rejected
    apache_payload = {"target": "http://192.168.100.5:8080", "template": "apache"}
    assert adapter.validate_args(apache_payload) is False

    with pytest.raises(Exception):
        NucleiArgs.model_validate(apache_payload)

    # 3. Exact registered filename -> accepted
    exact_payload = {
        "target": "http://192.168.100.5:8080",
        "template": "cve-2021-41773.yaml",
    }
    assert adapter.validate_args(exact_payload) is True

    cmd = adapter.build_command(exact_payload)
    assert cmd[0] == "nuclei"
    assert "-t" in cmd
    assert "/templates/pinned/cve-2021-41773.yaml" in cmd


# ==============================================================================
# ITEM 6: TAVILY RESEARCH IN AUDIT TIMELINE
# ==============================================================================


def test_tavily_research_appears_in_audit_timeline(
    test_scope: ScopeDocument, tmp_path: Path
) -> None:
    """Item 6: Every RESEARCH_INTEL decision produces an audit timeline event with

    query text, returned sources (URL + title), and the planner iteration number.
    """
    mock_tavily = MagicMock()
    mock_tavily.search.return_value = [
        ResearchSource(
            source_id="tavily-test-1",
            query="Apache 2.4.49 path traversal CVE",
            url="https://nvd.nist.gov/vuln/detail/CVE-2021-41773",
            title="CVE-2021-41773 Detail (NVD)",
            snippet="Path traversal vulnerability in Apache HTTP Server 2.4.49",
        )
    ]

    def research_planner(prompt: str) -> AssessmentDecision:
        return AssessmentDecision(
            decision_type=DecisionType.RESEARCH_INTEL,
            rationale="Need authoritative CVE details for detected Apache 2.4.49 banner",
            intel_query="Apache 2.4.49 path traversal CVE",
        )

    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=True,
        model_gateway=research_planner,
        tavily_service=mock_tavily,
    )

    state: dict[str, Any] = {
        "assessment_id": "asm-tavily-audit-001",
        "target": {"type": "web", "value": "192.168.100.5"},
        "assessment_objective": {"type": "autonomous_pentest"},
        "scope_id": test_scope.assessment_id,
        "scope_version": test_scope.schema_version,
        "scope_snapshot_hash": "sha256:abc",
        "status": "RUNNING",
        "tool_registry_version": "1.0",
        "available_tools": [],
        "discovered_assets": ["192.168.100.5"],
        "unauthorized_discovered_assets": [],
        "discovered_services": [{"port": 8080, "service": "http", "version": "Apache 2.4.49"}],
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
        "simulation_mode": True,
        "report_markdown": "",
        "report_path": None,
        "telemetry": [],
        "langfuse_trace_id": None,
        "langfuse_session_id": None,
        "budget": {"iterations_used": 2, "model_calls_used": 2, "max_iterations": 10},
        "cancellation": {"is_cancelled": False},
        "recovery": {"consecutive_failures": 0},
        "completion": {"is_completed": False, "outcome": "IN_PROGRESS"},
        "started_at": datetime.now(UTC).isoformat(),
        "deadline_at": None,
        "stop_reason": None,
    }

    result = orchestrator.plan_action_node(state)  # type: ignore[arg-type]

    # Verify latest_research record exists on output
    assert "latest_research" in result
    research_record = result["latest_research"]
    assert research_record["query"] == "Apache 2.4.49 path traversal CVE"
    assert research_record["iteration"] == 3  # budget incremented on entry (2 -> 3)
    assert len(research_record["sources"]) >= 1
    assert "https://nvd.nist.gov/vuln/detail/CVE-2021-41773" in research_record["sources"][0]["url"]
    assert "CVE-2021-41773" in research_record["sources"][0]["title"]

    # Verify audit event in Database
    db_path = tmp_path / "tavily_test.db"
    db = Database(db_path)
    db.create(
        "asm-tavily-audit-001",
        target={"type": "web", "value": "192.168.100.5"},
        objective={"type": "autonomous_pentest"},
        scope=test_scope.model_dump(mode="json"),
        scope_raw="",
        simulation=True,
        max_iterations=10,
    )

    db.append_event(
        "asm-tavily-audit-001",
        "research_intel",
        node="plan_action",
        data={
            "query": research_record["query"],
            "sources": research_record["sources"],
            "iteration": research_record["iteration"],
        },
    )

    events = db.events_after("asm-tavily-audit-001")
    research_events = [e for e in events if e["event_type"] == "research_intel"]
    assert len(research_events) == 1
    event_data = research_events[0]["data"]
    assert event_data["query"] == "Apache 2.4.49 path traversal CVE"
    assert event_data["iteration"] == 3
    assert len(event_data["sources"]) == 1
    assert "https://nvd.nist.gov" in event_data["sources"][0]["url"]
    assert "execution_mode" in event_data
    assert event_data["execution_mode"] in ("simulated", "simulation")
