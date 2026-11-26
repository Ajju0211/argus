"""Tests for Capability to Scope Category Mapping (TR-05)."""

import pytest

from core.executor.tool_registry import get_default_registry
from core.policy.policy_engine import PolicyEngine
from packages.contracts.actions import ActionProposal
from packages.contracts.scope import ActionConfig, ScopeDocument, normalize_scope


@pytest.fixture
def recon_only_scope() -> ScopeDocument:
    return normalize_scope({
        "assessment_id": "asm-scope-mapping-test",
        "targets": {"allowed_hosts": ["192.168.100.5"]},
        "ports": {"allowed_ports": [80, 8080]},
        "actions": {"allowed_categories": ["network_recon"]},
    })


def test_scope_allowing_only_network_recon_cannot_select_ffuf(recon_only_scope: ScopeDocument) -> None:
    """TR-05: A scope that allows only network_recon excludes ffuf (content_discovery)."""
    registry = get_default_registry()
    available = registry.available_tools(recon_only_scope)
    names = [t.tool_name for t in available]

    assert "nmap" in names
    assert "ffuf" not in names


def test_category_alias_normalization() -> None:
    """TR-05: Scope normalization maps aliases like 'recon', 'crawl', 'fuzz' to canonical categories."""
    scope = normalize_scope({
        "assessment_id": "asm-alias-test",
        "targets": {"allowed_hosts": ["10.0.0.1"]},
        "ports": {"allowed_ports": [80]},
        "actions": {"allowed_categories": ["recon", "crawl", "fuzz"]},
    })

    assert "network_recon" in scope.actions.allowed_categories
    assert "web_crawl" in scope.actions.allowed_categories
    assert "content_discovery" in scope.actions.allowed_categories


def test_verification_replay_allowed_on_in_scope_target(recon_only_scope: ScopeDocument) -> None:
    """TR-05: verification_replay is allowed on an authorized target even if not in allowed_categories."""
    engine = PolicyEngine(recon_only_scope)

    proposal = ActionProposal(
        action_id="act-replay-01",
        target_host="192.168.100.5",
        target_port=8080,
        tool_name="nuclei",
        action_category="verification_replay",
        arguments={"target": "http://192.168.100.5:8080", "template": "cve-2021-41773.yaml"},
        rationale="Replay finding proof to independently confirm vulnerability",
        expected_evidence="Reproduction artifact",
    )

    decision = engine.evaluate(proposal)
    assert decision.approved is True


def test_verification_replay_denied_on_out_of_scope_target(recon_only_scope: ScopeDocument) -> None:
    """TR-05: verification_replay cannot target a host outside the authorized envelope."""
    engine = PolicyEngine(recon_only_scope)

    proposal = ActionProposal(
        action_id="act-replay-02",
        target_host="192.168.100.99",  # Outside allowed_hosts!
        target_port=8080,
        tool_name="nuclei",
        action_category="verification_replay",
        arguments={"target": "http://192.168.100.99:8080", "template": "cve-2021-41773.yaml"},
        rationale="Replay finding proof on unauthorized target",
        expected_evidence="Reproduction artifact",
    )

    decision = engine.evaluate(proposal)
    assert decision.approved is False
    assert "outside allowed targets" in decision.reason or "not in allowed hosts" in decision.reason
