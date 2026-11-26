"""Tests for physical separation of simulation and live execution (D-04, LE-02).

Validates:
- Live executor never calls simulation or produces canned outputs.
- Missing binary in live mode returns exit code 127 naming the missing binary.
- Simulation executor is explicitly injected only when simulation_mode is True.
"""

from pathlib import Path
from unittest.mock import patch
import pytest

from engine.graph import AssessmentOrchestrator
from engine.simulation.executor import SimulationToolExecutor
from packages.contracts.actions import ActionProposal
from packages.contracts.scope import ScopeDocument

SCOPE_YAML = """
schema_version: "1.0"
assessment_id: "scope-sep-test"
name: "Separation Test Scope"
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


def test_live_executor_never_calls_simulation(test_scope: ScopeDocument) -> None:
    """LE-02: _default_tool_executor in live mode never imports or invokes simulation output generator."""
    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=False,
    )

    proposal = ActionProposal(
        action_id="act-live-001",
        target_host="192.168.100.5",
        target_port=8080,
        tool_name="nuclei",
        action_category="active_template_check",
        arguments={"target": "http://192.168.100.5:8080", "template": "cve-2021-41773.yaml"},
        rationale="Check for Apache path traversal",
        expected_evidence="Path traversal output",
    )

    with patch("engine.simulation.executor.simulate_or_probe_tool") as mock_sim:
        # If nuclei is missing on host, it returns 127 without calling simulation
        retcode, stdout, stderr = orchestrator._default_tool_executor(proposal)
        mock_sim.assert_not_called()
        assert "[SIMULATION_MODE]" not in stdout


def test_missing_binary_returns_named_error(test_scope: ScopeDocument) -> None:
    """LE-02: A missing tool binary in live mode returns exit code 127 with binary name."""
    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=False,
    )

    proposal = ActionProposal(
        action_id="act-live-missing",
        target_host="192.168.100.5",
        target_port=8080,
        tool_name="nuclei",
        action_category="active_template_check",
        arguments={"target": "http://192.168.100.5:8080", "template": "cve-2021-41773.yaml"},
        rationale="Check for Apache path traversal",
        expected_evidence="Path traversal output",
    )

    with patch("shutil.which", return_value=None):
        retcode, stdout, stderr = orchestrator._default_tool_executor(proposal)
        assert retcode == 127
        assert "Binary 'nuclei' is not installed on system PATH" in stderr


def test_simulation_executor_is_injected_explicitly(test_scope: ScopeDocument) -> None:
    """LE-02: SimulationToolExecutor is injected only when simulation_mode is True."""
    # Live mode: uses default live executor
    orch_live = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=False,
    )
    assert not isinstance(orch_live.tool_executor, SimulationToolExecutor)

    # Simulation mode: uses SimulationToolExecutor
    orch_sim = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=True,
    )
    assert isinstance(orch_sim.tool_executor, SimulationToolExecutor)
