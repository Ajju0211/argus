"""Tests for Tool Registry v2 and Deterministic Shortlist (TR-03)."""

from unittest.mock import patch
import pytest

from core.executor.tool_registry import ToolRegistry, get_default_registry
from packages.contracts.scope import ActionConfig, ScopeDocument, normalize_scope


@pytest.fixture
def sample_scope() -> ScopeDocument:
    return normalize_scope({
        "assessment_id": "asm-shortlist-test",
        "targets": {"allowed_hosts": ["10.0.0.1"]},
        "ports": {"allowed_ports": [80, 443]},
        "actions": {"allowed_categories": ["network_recon", "web_crawl"]},
    })


def test_unavailable_tool_excluded(sample_scope: ScopeDocument) -> None:
    """TR-03: available_tools excludes any tool whose check_availability returns False."""
    registry = get_default_registry()

    with patch.object(registry.get("nmap"), "check_availability", return_value=(False, "nmap binary missing")):
        available = registry.available_tools(sample_scope)
        names = [t.tool_name for t in available]
        assert "nmap" not in names


def test_category_filtering(sample_scope: ScopeDocument) -> None:
    """TR-03: available_tools filters tools by scope.actions.allowed_categories."""
    # Scope allows network_recon and web_crawl, does not allow active_template_check
    registry = get_default_registry()
    available = registry.available_tools(sample_scope)
    names = [t.tool_name for t in available]

    # nmap is in network_recon -> allowed
    assert "nmap" in names
    # nuclei is active_template_check -> excluded!
    assert "nuclei" not in names


def test_shortlist_is_deterministic(sample_scope: ScopeDocument) -> None:
    """TR-03: shortlist produces identical sorted tool lists on repeated identical inputs."""
    registry = get_default_registry()

    res1 = registry.shortlist(
        observations=[],
        strategy="Perform web crawling and passive vulnerability identification",
        objective="Enumerate web application structure",
        scope=sample_scope,
        limit=3,
    )
    res2 = registry.shortlist(
        observations=[],
        strategy="Perform web crawling and passive vulnerability identification",
        objective="Enumerate web application structure",
        scope=sample_scope,
        limit=3,
    )

    names1 = [t.tool_name for t in res1]
    names2 = [t.tool_name for t in res2]
    assert names1 == names2
    assert len(names1) <= 3


def test_prompt_view_respects_char_budget() -> None:
    """TR-03: describe_for_prompt respects max_chars budget."""
    registry = get_default_registry()
    # Large budget
    full_desc = registry.describe_for_prompt(max_chars=6000)
    assert "Available Tools Manifest" in full_desc
    assert len(full_desc) <= 6000

    # Very tight budget
    tight_desc = registry.describe_for_prompt(max_chars=300)
    assert len(tight_desc) <= 300
    assert "... [Additional tools omitted for prompt budget]" in tight_desc


def test_capability_index_returns_inverted_mapping() -> None:
    """TR-03: capability_index maps capability IDs to tool names."""
    registry = get_default_registry()
    index = registry.capability_index()

    assert "network_recon" in index
    assert "nmap" in index["network_recon"]
    assert "content_discovery" in index
    assert "ffuf" in index["content_discovery"]

