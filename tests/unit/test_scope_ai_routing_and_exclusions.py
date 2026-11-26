"""TDD regression tests for AI-first scope routing (prompts & files) and port/host exclusions."""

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
from core.scope.natural_language import extract_denied_ports, resolve_natural_language
from engine.graph import AssessmentOrchestrator, create_initial_state
from packages.contracts.scope import normalize_scope

USER_PROMPT = (
    "Inspect the web application running at http://localhost:8088. "
    "Assess for vulnerabilities and security misconfigurations, but do not scan port 22."
)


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


# ---------------------------------------------------------------------------
# 1. Deterministic NL exclusions (port 22 must NEVER leak into allowed_ports)
# ---------------------------------------------------------------------------


def test_extract_denied_ports_recognizes_negated_port_clauses() -> None:
    assert extract_denied_ports(USER_PROMPT) == [22]
    assert extract_denied_ports(
        "Scan 10.0.0.5 on ports 80 and 443, never scan ports 22, 25, or 3389."
    ) == [22, 25, 3389]
    assert extract_denied_ports("Exclude port 22 and avoid port 445 from scope.") == [22, 445]


def test_nl_resolver_puts_negated_port_22_in_denied_ports_only() -> None:
    res = resolve_natural_language(USER_PROMPT)
    assert res.is_natural_language is True
    assert res.scope is not None
    assert res.scope["targets"]["allowed_hosts"] == ["localhost"]
    assert res.scope["ports"]["allowed_ports"] == [8088]
    assert 22 not in res.scope["ports"]["allowed_ports"]
    assert 22 in res.scope["ports"]["denied_ports"]


def test_nl_resolver_handles_multiple_excluded_ports_and_hosts() -> None:
    text = (
        "Assess 10.0.0.5 on ports 80, 443, 8080, "
        "but avoid ports 22, 25 and do not touch 10.0.0.1."
    )
    res = resolve_natural_language(text)
    assert res.scope is not None
    assert res.scope["targets"]["allowed_hosts"] == ["10.0.0.5"]
    assert res.scope["targets"]["denied_hosts"] == ["10.0.0.1"]
    assert res.scope["ports"]["allowed_ports"] == [80, 443, 8080]
    assert res.scope["ports"]["denied_ports"] == [22, 25]


# ---------------------------------------------------------------------------
# 2. AI scope interpretation hard safety floor (subtract denied ports/hosts)
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ai_scope_interpretation_subtracts_denied_ports_even_if_llm_leaks_port_22(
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

    # Simulate an imperfect LLM that accidentally echoed port 22 into `ports`
    # and forgot to add 22 to `denied_ports`.
    llm_payload = json.dumps(
        {
            "name": "Assessment-Localhost-Web",
            "hosts": ["http://localhost:8088"],
            "ports": [8088, 22],
            "subnets": [],
            "denied_hosts": [],
            "denied_ports": [],
            "action_categories": ["network_recon", "web_crawl", "active_template_check"],
            "objective_type": "find_cve",
            "objective_description": "Assess web app at localhost:8088",
            "notes": ["Interpreted localhost:8088"],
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
    assert result.scope_document is not None
    assert result.scope_document.targets.allowed_hosts == ["localhost"]
    assert result.scope_document.ports.allowed_ports == [8088]
    assert 22 not in result.scope_document.ports.allowed_ports
    assert 22 in result.scope_document.ports.denied_ports


# ---------------------------------------------------------------------------
# 3. Route behavior: prompts AND uploaded files go to AI when use_ai=True
# ---------------------------------------------------------------------------


def test_scope_parse_routes_normal_prompt_to_ai_when_use_ai_true(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: dict[str, Any] = {}

    async def fake_interpret(text: str, **kwargs: Any) -> Any:
        called["text"] = text
        called["kwargs"] = kwargs
        return await interpret_natural_language_scope(text, **kwargs)

    monkeypatch.setattr("core.scope.interpretation.interpret_natural_language_scope", fake_interpret)

    resp = api_client.post(
        "/api/v1/scope/parse",
        json={"file_content": USER_PROMPT, "use_ai": True},
    )
    assert resp.status_code == 200, resp.text
    assert called.get("text") == USER_PROMPT
    data = resp.json()
    assert data["read_back"]["summary"]["permitted_ports"] == [8088]
    assert 22 not in data["read_back"]["summary"]["permitted_ports"]
    assert "22" in data["read_back"]["summary"]["denied_boundaries"]


def test_scope_parse_multipart_file_reads_use_ai_after_file_and_routes_to_ai(
    api_client: TestClient, monkeypatch: pytest.MonkeyPatch
) -> None:
    called: dict[str, Any] = {}

    async def fake_interpret(text: str, **kwargs: Any) -> Any:
        called["text"] = text
        called["kwargs"] = kwargs
        return await interpret_natural_language_scope(text, **kwargs)

    monkeypatch.setattr("core.scope.interpretation.interpret_natural_language_scope", fake_interpret)

    resp = api_client.post(
        "/api/v1/scope/parse",
        files={"file": ("engagement.txt", USER_PROMPT.encode("utf-8"), "text/plain")},
        data={"use_ai": "true"},
    )
    assert resp.status_code == 200, resp.text
    assert called.get("text") == USER_PROMPT
    data = resp.json()
    assert data["read_back"]["summary"]["permitted_ports"] == [8088]
    assert 22 not in data["read_back"]["summary"]["permitted_ports"]
    assert "22" in data["read_back"]["summary"]["denied_boundaries"]


def test_scope_interpret_endpoint_accepts_multipart_file_upload(
    api_client: TestClient,
) -> None:
    resp = api_client.post(
        "/api/v1/scope/interpret",
        files={"file": ("scope-notes.md", f"# Engagement\n\n{USER_PROMPT}".encode(), "text/markdown")},
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    assert data["is_valid"] is True
    assert data["read_back"]["summary"]["permitted_ports"] == [8088]
    assert 22 not in data["read_back"]["summary"]["permitted_ports"]
    assert "22" in data["read_back"]["summary"]["denied_boundaries"]


# ---------------------------------------------------------------------------
# 4. End-to-end assessment creation & recon defense-in-depth
# ---------------------------------------------------------------------------


def test_create_assessment_from_parsed_prompt_targets_8088_not_22(
    api_client: TestClient,
) -> None:
    parse_resp = api_client.post(
        "/api/v1/scope/parse",
        json={"file_content": USER_PROMPT, "use_ai": True},
    )
    assert parse_resp.status_code == 200, parse_resp.text
    parsed = parse_resp.json()

    create_resp = api_client.post(
        "/api/v1/assessments",
        json={
            "name": "Localhost Web Check",
            "scope_yaml": parsed["normalized_yaml"],
            "scope_digest": parsed["scope_hash"],
            "require_confirmation": True,
            "objective": {"type": "find_cve"},
            "simulation": True,
            "auto_confirm": True,
            "auto_start": False,
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    created = create_resp.json()
    assert created["target"]["value"] == "http://localhost:8088"
    assert ":22" not in created["target"]["value"]


def test_recon_node_never_includes_denied_port_in_nmap_arguments(tmp_path: Path) -> None:
    scope = normalize_scope(
        {
            "assessment_id": "asm-no-22",
            "targets": {"allowed_hosts": ["localhost"]},
            "ports": {"allowed_ports": [8088], "denied_ports": [22]},
            "actions": {"allowed_categories": ["network_recon", "service_fingerprint"]},
        }
    )
    dispatched: list[dict[str, Any]] = []

    def fake_executor(proposal: Any) -> tuple[int, str, str]:
        dispatched.append(proposal.model_dump())
        return 0, "<nmaprun></nmaprun>", ""

    orch = AssessmentOrchestrator(
        scope=scope,
        evidence_vault=EvidenceVault(base_dir=tmp_path / "vault"),
        tool_executor=fake_executor,
        simulation_mode=True,
    )
    state = create_initial_state(
        assessment_id="asm-no-22",
        target={"type": "web", "value": "http://localhost:8088"},
        objective={"type": "find_cve"},
        scope=scope,
        scope_yaml_raw="targets: [localhost]",
    )
    orch.recon_node(state)

    assert dispatched
    for act in dispatched:
        ports_arg = str(act.get("arguments", {}).get("ports", ""))
        assert "22" not in ports_arg.split(",")
        assert act.get("target_port") != 22
