import pytest
from engine.prompts import format_planning_prompt, SYSTEM_PROMPT, summarize_observations
from engine.planning.selector import CandidateTool
from core.executor.tool_registry import ToolRegistry
from integrations.tools.nmap_adapter import NmapAdapter
from integrations.tools.nuclei_adapter import NucleiAdapter


def test_prompt_contains_only_shortlist():
    nmap = NmapAdapter()
    nuclei = NucleiAdapter()

    # Create candidate tool shortlist with only nmap
    candidate = CandidateTool(
        tool=nmap,
        score=45,
        why_candidate="matches initial discovery strategy",
        score_components={"strategy": 45},
    )

    prompt = format_planning_prompt(
        target={"type": "network", "value": "192.168.1.1"},
        objective={"discover_services": True},
        available_tools=[candidate],
        discovered_assets=["192.168.1.1"],
        discovered_services=[],
        observations=[],
        research_refs=[],
        findings=[],
        action_history=[],
        blocked_actions=[],
        current_strategy="INITIAL_RECON",
    )

    assert "nmap" in prompt
    assert "matches initial discovery strategy" in prompt
    # nuclei was not shortlisted, so it should NOT appear in the registered tools section
    assert "Tool: nuclei" not in prompt


def test_prompt_includes_abort_condition():
    prompt = format_planning_prompt(
        target={"type": "web", "value": "http://localhost:8080"},
        objective={"find_cve": True},
        available_tools=[],
        discovered_assets=[],
        discovered_services=[],
        observations=[],
        research_refs=[],
        findings=[],
        action_history=[],
        blocked_actions=[],
        current_strategy="CVE_VERIFICATION",
    )

    # Prompt instructions must require abort_condition and hypothesis
    assert "abort_condition" in prompt.lower()
    assert "hypothesis" in prompt.lower()
    assert "abort_condition" in SYSTEM_PROMPT.lower()


def test_context_is_summarized_after_n_observations():
    observations = [
        {"observation_type": "port_discovered", "port": 80, "target": "10.0.0.1"},
        {"observation_type": "port_discovered", "port": 443, "target": "10.0.0.1"},
        {"observation_type": "port_discovered", "port": 8080, "target": "10.0.0.1"},
        {"observation_type": "service_version", "service": "apache", "version": "2.4"},
        {"observation_type": "banner_grab", "data": "test banner"},
        {"observation_type": "url_discovered", "url": "/admin"},
        {"observation_type": "url_discovered", "url": "/login"},
        {"observation_type": "url_discovered", "url": "/api"},
        {"observation_type": "header_analyzed", "header": "Server"},
        {"observation_type": "cve_candidate", "cve": "CVE-2021-41773"},
    ]

    # With recent_count = 3, 7 observations should be summarized
    summary_text, recent = summarize_observations(observations, recent_count=3)
    assert len(recent) == 3
    assert "[Summarized 7 prior observations]" in summary_text
    assert "port_discovered" in summary_text

    # Prompt test
    prompt = format_planning_prompt(
        target={"type": "web", "value": "http://10.0.0.1"},
        objective={"find_cve": True},
        available_tools=[],
        discovered_assets=["10.0.0.1"],
        discovered_services=[],
        observations=observations,
        research_refs=[],
        findings=[],
        action_history=[],
        blocked_actions=[],
        current_strategy="CVE_VERIFICATION",
        max_recent_observations=3,
    )

    assert "[Summarized 7 prior observations]" in prompt
    assert "Recent Observations (3):" in prompt

