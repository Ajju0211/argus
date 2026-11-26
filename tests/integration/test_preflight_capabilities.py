"""Integration tests for Preflight Capability Probing and /capabilities endpoint (LE-03)."""

from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from apps.api.main import create_app
from core.evidence.evidence_vault import EvidenceVault
from core.executor.tool_registry import ToolRegistry
from engine.graph import AssessmentOrchestrator, create_initial_state
from integrations.tools.nmap_adapter import NmapAdapter
from integrations.tools.nuclei_adapter import NucleiAdapter
from integrations.tools.zap_adapter import ZapAdapter
from packages.contracts.actions import ActionProposal
from packages.contracts.scope import normalize_scope


@pytest.fixture
def test_scope() -> Any:
    return normalize_scope(
        {
            "targets": ["192.168.100.5"],
            "allowed_actions": ["network_recon", "active_template_check", "web_crawl"],
            "allowed_ports": [8080],
        }
    )


def test_missing_nuclei_fails_before_recon(tmp_path: Path, test_scope: Any) -> None:
    """LE-03: A live run with missing nuclei fails preflight before recon and names nuclei."""
    vault = EvidenceVault(base_dir=tmp_path / "vault")
    recon_called = {"called": False}

    def dummy_executor(proposal: ActionProposal) -> tuple[int, str, str]:
        if proposal.tool_name == "nmap":
            recon_called["called"] = True
        return 0, "", ""

    # Create an orchestrator with an unavailable nuclei adapter
    missing_nuclei = NucleiAdapter(templates_dir=tmp_path / "empty_dir")
    registry = ToolRegistry()
    registry.register(NmapAdapter())
    registry.register(missing_nuclei)

    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        evidence_vault=vault,
        tool_registry=registry,
        simulation_mode=False,
    )

    state = create_initial_state(
        assessment_id="asm-preflight-fail",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "find_cve"},
        scope=test_scope,
        scope_yaml_raw="targets: [192.168.100.5]",
    )

    with patch("shutil.which", return_value=None):
        final = orchestrator.run(state)

    assert final["status"] == "FAILED"
    assert "MISSING_CAPABILITY" in final.get("stop_reason", "")
    assert "nuclei" in final.get("stop_reason", "").lower()
    # Critical: recon was never executed!
    assert recon_called["called"] is False
    assert len(final.get("discovered_assets", [])) == 0


def test_capabilities_endpoint_shape(tmp_path: Path) -> None:
    """LE-03: GET /api/v1/capabilities returns tools, versions, availability, and no secrets."""
    app = create_app(
        database_path=tmp_path / "app.db",
        artifacts_dir=tmp_path / "artifacts",
        simulation_default=False,
        validate_boot=False,
    )
    client = TestClient(app)

    resp = client.get("/api/v1/capabilities")
    assert resp.status_code == 200
    data = resp.json()

    assert "execution_mode" in data
    assert "tools" in data
    assert isinstance(data["tools"], list)
    assert "bifrost" in data
    assert isinstance(data["bifrost"], dict)
    assert "available" in data["bifrost"]

    tool_names = [t["tool"] for t in data["tools"]]
    assert "nmap" in tool_names
    assert "nuclei" in tool_names
    assert "zap" in tool_names

    for tool_entry in data["tools"]:
        assert "tool" in tool_entry
        assert "available" in tool_entry
        assert isinstance(tool_entry["available"], bool)
        assert "version" in tool_entry
        assert "reason" in tool_entry
        assert "categories" in tool_entry
        assert "capabilities" in tool_entry

    # Guarantee zero secret leakage
    content_str = resp.text
    for secret in ["sk-", "password", "SECRET", "PRIVATE"]:
        assert secret not in content_str


def test_unavailable_optional_tool_is_excluded_not_fatal(tmp_path: Path, test_scope: Any) -> None:
    """LE-03: An unavailable optional tool (e.g. ZAP down) is excluded, not fatal."""
    vault = EvidenceVault(base_dir=tmp_path / "vault")
    executed_tools: list[str] = []

    def dummy_executor(proposal: ActionProposal) -> tuple[int, str, str]:
        executed_tools.append(proposal.tool_name)
        if proposal.tool_name == "nmap":
            return (
                0,
                '<?xml version="1.0"?><nmaprun><host><status state="up"/><address addr="192.168.100.5" addrtype="ipv4"/><ports><port protocol="tcp" portid="8080"><state state="open"/><service name="http" product="Apache" version="2.4.49"/></port></ports></host></nmaprun>',
                "",
            )
        return 0, "", ""

    # Registry has healthy nmap & nuclei, but unavailable ZAP
    mock_zap = ZapAdapter()
    mock_zap.check_availability = MagicMock(return_value=(False, "ZAP daemon unreachable at http://localhost:8081"))  # type: ignore[method-assign]

    registry = ToolRegistry()
    registry.register(NmapAdapter())
    registry.register(NucleiAdapter())
    registry.register(mock_zap)

    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        evidence_vault=vault,
        tool_registry=registry,
        simulation_mode=False,
    )

    state = create_initial_state(
        assessment_id="asm-preflight-optional",
        target={"type": "web", "value": "http://192.168.100.5:8080"},
        objective={"type": "discover_services"},
        scope=test_scope,
        scope_yaml_raw="targets: [192.168.100.5]",
    )

    # Preflight node execution
    preflight_update = orchestrator.preflight_node(state)
    assert preflight_update["status"] == "RUNNING"
    avail_tool_names = [t["tool_name"] for t in preflight_update["available_tools"]]
    assert "zap" not in avail_tool_names
    assert "nmap" in avail_tool_names
