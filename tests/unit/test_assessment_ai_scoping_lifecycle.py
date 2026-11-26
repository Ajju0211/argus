"""End-to-end tests for AI-first scope interpretation and execution lifecycle (prompts & files).

Verifies that:
1. Every assessment created from user prompt or uploaded file routes through AI interpretation.
2. Proper scope (allowed hosts/subnets, allowed ports, denied hosts/ports, objective) is created.
3. Execution strictly follows scope rules from start to end (recon, policy gate, planner, completion).
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from apps.api.main import create_app
from core.config import Settings
from core.evidence.evidence_vault import EvidenceVault
from core.scope.interpretation import interpret_natural_language_scope
from engine.graph import AssessmentOrchestrator, create_initial_state
from packages.contracts.actions import ActionProposal
from packages.contracts.scope import normalize_scope

USER_PROMPT = (
    "Inspect the web application running at http://localhost:8088. "
    "Assess for vulnerabilities and security misconfigurations, but do not scan port 22."
)

FILE_PROMPT = """# Target Engagement Scope
Please assess the staging service at http://staging.internal.local:8443 and inspect web APIs.
Do not touch or scan port 22 or port 25.
"""


@pytest.fixture
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> TestClient:
    monkeypatch.setenv("ARGUS_API_KEY", "")
    monkeypatch.setenv("ARGUS_BIFROST_API_KEY", "")
    monkeypatch.setenv("ARGUS_DEV_MODE", "true")
    monkeypatch.setenv("ARGUS_SIMULATION_MODE", "true")
    app = create_app(
        database_path=tmp_path / "test.db",
        artifacts_dir=tmp_path / "artifacts",
        simulation_default=True,
        validate_boot=False,
    )
    return TestClient(app)


def test_create_assessment_directly_from_user_prompt_uses_ai_and_enforces_scope(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    called_ai = False

    async def tracking_interpret(*args: Any, **kwargs: Any) -> Any:
        nonlocal called_ai
        called_ai = True
        return await interpret_natural_language_scope(*args, **kwargs)

    monkeypatch.setattr(
        "core.scope.interpretation.interpret_natural_language_scope",
        tracking_interpret,
    )

    resp = api_client.post(
        "/api/v1/assessments",
        json={
            "name": "Prompt Scoped Run",
            "prompt": USER_PROMPT,
            "simulation": True,
            "auto_confirm": True,
            "auto_start": False,
        },
    )
    assert resp.status_code == 201, resp.text
    assert called_ai is True
    data = resp.json()
    assert data["target"]["value"] == "http://localhost:8088"
    assert ":22" not in data["target"]["value"]


def test_create_assessment_from_file_content_uses_ai_and_enforces_scope(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    called_ai = False

    async def tracking_interpret(*args: Any, **kwargs: Any) -> Any:
        nonlocal called_ai
        called_ai = True
        return await interpret_natural_language_scope(*args, **kwargs)

    monkeypatch.setattr(
        "core.scope.interpretation.interpret_natural_language_scope",
        tracking_interpret,
    )

    resp = api_client.post(
        "/api/v1/assessments",
        json={
            "name": "File Scoped Run",
            "file_content": FILE_PROMPT,
            "filename": "scope.md",
            "simulation": True,
            "auto_confirm": True,
            "auto_start": False,
        },
    )
    assert resp.status_code == 201, resp.text
    assert called_ai is True
    data = resp.json()
    assert "staging.internal.local" in data["target"]["value"]
    assert ":8443" in data["target"]["value"]


def test_create_assessment_with_unstructured_scope_yaml_routes_to_ai(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    called_ai = False

    async def tracking_interpret(*args: Any, **kwargs: Any) -> Any:
        nonlocal called_ai
        called_ai = True
        return await interpret_natural_language_scope(*args, **kwargs)

    monkeypatch.setattr(
        "core.scope.interpretation.interpret_natural_language_scope",
        tracking_interpret,
    )

    resp = api_client.post(
        "/api/v1/assessments",
        json={
            "name": "Unstructured Scope Run",
            "scope_yaml": USER_PROMPT,
            "simulation": True,
            "auto_confirm": True,
            "auto_start": False,
        },
    )
    assert resp.status_code == 201, resp.text
    assert called_ai is True
    data = resp.json()
    assert data["target"]["value"] == "http://localhost:8088"


@pytest.mark.asyncio
async def test_ai_scope_interpretation_handles_live_model_and_strictly_excludes_denied_ports(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from core import config as config_mod

    monkeypatch.setattr(
        config_mod,
        "get_settings",
        lambda: Settings(
            BIFROST_API_KEY="test-key",
            BIFROST_BASE_URL="https://bifrost.test/v1",
            BIFROST_PRIMARY_MODEL="openai/gpt-4o",
            BIFROST_FALLBACK_MODEL="openai/gpt-4o",
        ),
    )

    llm_payload = json.dumps(
        {
            "name": "Assessment-Localhost-Web",
            "hosts": ["http://localhost:8088"],
            "ports": [8088],
            "subnets": [],
            "denied_hosts": [],
            "denied_ports": [22],
            "action_categories": ["network_recon", "web_crawl", "active_template_check"],
            "objective_type": "find_cve",
            "objective_description": "Vulnerability scan localhost:8088 excluding port 22",
            "notes": ["Properly excluded port 22."],
        }
    )

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={
                "choices": [{"message": {"content": llm_payload}}],
                "usage": {"prompt_tokens": 50, "completion_tokens": 30, "total_tokens": 80},
            },
        )

    result = await interpret_natural_language_scope(
        USER_PROMPT,
        transport=httpx.MockTransport(handler),
    )
    assert result.is_valid is True
    assert result.ai_assisted is True
    doc = result.scope_document
    assert doc is not None
    assert doc.targets.allowed_hosts == ["localhost"]
    assert doc.ports.allowed_ports == [8088]
    assert 22 not in doc.ports.allowed_ports
    assert 22 in doc.ports.denied_ports


def test_execution_follows_scope_rule_from_start_to_end(tmp_path: Path) -> None:
    scope = normalize_scope(
        {
            "assessment_id": "asm-strict-scope",
            "targets": {
                "allowed_hosts": ["localhost"],
                "denied_hosts": ["10.0.0.1"],
            },
            "ports": {
                "allowed_ports": [8088],
                "denied_ports": [22],
            },
            "actions": {
                "allowed_categories": ["network_recon", "web_crawl", "active_template_check"],
            },
            "objective": {"type": "find_cve"},
        }
    )

    dispatched: list[dict[str, Any]] = []

    def mock_executor(proposal: Any) -> tuple[int, str, str]:
        dispatched.append(proposal.model_dump())
        return 0, "<xml>Scan completed</xml>", ""

    vault = EvidenceVault(base_dir=tmp_path / "vault")
    orchestrator = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=vault,
        tool_executor=mock_executor,
        simulation_mode=True,
    )

    # 1. Validation node enforces valid scope
    state = create_initial_state(
        assessment_id="asm-strict-scope",
        target={"type": "web", "value": "http://localhost:8088"},
        objective={"type": "find_cve"},
        scope=scope,
        scope_yaml_raw="targets: [localhost]",
    )
    val_res = orchestrator.validate_scope_node(state)
    assert val_res.get("status") == "RUNNING"

    # 2. Recon node enforces scope: targets port 8088, strictly excludes port 22
    recon_res = orchestrator.recon_node(state)
    assert dispatched
    for act in dispatched:
        ports_val = str(act.get("arguments", {}).get("ports", ""))
        assert "22" not in ports_val.split(",")
        assert act.get("target_port") != 22

    # 3. Policy gate strictly blocks any proposal violating scope rules
    denied_proposal = ActionProposal(
        action_id="act-denied-port-22",
        target_host="localhost",
        target_port=22,
        tool_name="nmap",
        action_category="network_recon",
        arguments={"ports": "22"},
        rationale="Attempting prohibited port 22",
        expected_evidence="SSH banner",
    )
    state["current_action"] = denied_proposal.model_dump()
    gate_res = orchestrator.policy_gate_node(state)
    assert gate_res.get("current_action") is None
    assert len(gate_res.get("blocked_actions", [])) == 1
    assert "denied_reason" in gate_res["blocked_actions"][0]

    # 4. Policy gate blocks prohibited category
    denied_cat_proposal = ActionProposal(
        action_id="act-denied-dos",
        target_host="localhost",
        target_port=8088,
        tool_name="nuclei",
        action_category="denial_of_service",
        arguments={"target": "http://localhost:8088"},
        rationale="Attempting prohibited denial of service",
        expected_evidence="Service down",
    )
    state["current_action"] = denied_cat_proposal.model_dump()
    gate_res_cat = orchestrator.policy_gate_node(state)
    assert gate_res_cat.get("current_action") is None
