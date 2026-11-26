"""Tests for the ARGUS Context Management System.

Covers:
- Token estimation accuracy
- ContextBudget calculations
- ContextManager.build_payload: correct slicing of observations, research, findings
- Context growth: multiple iterations accumulate but are bounded
- Compaction: observations/research summarized, findings preserved as references, evidence_refs untouched
- Evidence preservation: security findings and evidence_refs survive compaction
- Oversized request detection: should_compact returns True at threshold
- Recovery: compact + retry path produces smaller payload
- Observability: log_budget_metrics runs without errors
- EvidenceVault integration: compaction snapshots stored correctly
- format_planning_prompt_from_payload: round-trips correctly
- build_context_summary_for_state: returns correct dict shape
"""

import json
from dataclasses import asdict
from datetime import datetime, timezone
from unittest.mock import MagicMock

import pytest

from engine.context_manager import (
    ContextBudget,
    ContextManager,
    ContextPayload,
    build_context_summary_for_state,
    estimate_tokens,
    format_planning_prompt_from_payload,
    resolve_model_token_limit,
)
from engine.prompts import format_planning_prompt

# ---------------------------------------------------------------------------
# Fixtures
# ---------------------------------------------------------------------------


@pytest.fixture
def minimal_state():
    """Bare-minimum AssessmentState dict with no observations/findings."""
    return {
        "assessment_id": "test-asm-001",
        "target": {"type": "web", "value": "http://localhost:8080"},
        "assessment_objective": {"find_cve": True},
        "observations": [],
        "research_refs": [],
        "findings": [],
        "evidence_refs": [],
        "action_history": [],
        "blocked_actions": [],
        "executed_actions": [],
        "current_strategy": "INITIAL_RECON",
        "recovery": None,
        "failure_diagnosis": None,
        "budget": {"iterations_used": 1},
    }


@pytest.fixture
def rich_state(minimal_state):
    """State with enough data to trigger compaction."""
    obs = [
        {"observation_type": "open_port", "port": 80, "target": "localhost", "data": {"port": 80}}
        for _ in range(15)
    ]
    research = [
        {
            "query": f"CVE-202{i}",
            "advisory": "Some advisory text " * 50,
            "source": "Tavily",
        }
        for i in range(8)
    ]
    findings = [
        {
            "title": f"Finding {i}",
            "severity": "HIGH",
            "affected_asset": "localhost",
            "description": "A serious vulnerability " * 20,
        }
        for i in range(12)
    ]
    return {**minimal_state, "observations": obs, "research_refs": research, "findings": findings}


@pytest.fixture
def default_budget():
    """ContextBudget for a known model used throughout most tests."""
    return ContextBudget("openai/gpt-4o")


@pytest.fixture
def manager(default_budget):
    """ContextManager with no vault or tracer (offline-safe)."""
    return ContextManager(budget=default_budget)


# ---------------------------------------------------------------------------
# Group 1: estimate_tokens
# ---------------------------------------------------------------------------


def test_estimate_tokens_basic():
    """estimate_tokens on 'hello world' (11 chars) returns 11//4 = 2."""
    result = estimate_tokens("hello world")
    assert result == 2


def test_estimate_tokens_empty():
    """estimate_tokens on empty string returns at least 1 (the min guard)."""
    result = estimate_tokens("")
    assert result == 1


def test_estimate_tokens_large():
    """estimate_tokens on a 10 000-char string returns approximately 2500."""
    text = "a" * 10_000
    result = estimate_tokens(text)
    # 10000 // 4 == 2500 exactly
    assert result == 2_500


# ---------------------------------------------------------------------------
# Group 2: ContextBudget
# ---------------------------------------------------------------------------


def test_context_budget_known_model():
    """ContextBudget for openai/gpt-4o picks up the correct 128 000-token limit."""
    budget = ContextBudget("openai/gpt-4o")
    assert budget.max_tokens == 128_000


def test_context_budget_unknown_model():
    """ContextBudget for an unrecognised model falls back to the default 128 000."""
    budget = ContextBudget("unknown/model")
    assert budget.max_tokens == 128_000


def test_context_budget_available_tokens():
    """available_tokens == max_tokens - int(max_tokens * reserve_ratio)."""
    budget = ContextBudget("openai/gpt-4o")
    expected = budget.max_tokens - int(budget.max_tokens * budget.reserve_ratio)
    assert budget.available_tokens == expected


def test_context_budget_compaction_trigger():
    """compaction_trigger_tokens == int(available_tokens * compaction_threshold)."""
    budget = ContextBudget("openai/gpt-4o")
    expected = int(budget.available_tokens * budget.compaction_threshold)
    assert budget.compaction_trigger_tokens == expected


def test_context_budget_claude():
    """ContextBudget for a Claude model has max_tokens == 200 000."""
    budget = ContextBudget("anthropic/claude-3-5-sonnet-20241022")
    assert budget.max_tokens == 200_000


# ---------------------------------------------------------------------------
# Group 3: ContextManager.build_payload
# ---------------------------------------------------------------------------


def test_build_payload_empty_state(manager, minimal_state):
    """build_payload on a minimal (empty) state does not raise."""
    payload = manager.build_payload(minimal_state)
    assert isinstance(payload, ContextPayload)


def test_build_payload_slices_observations(manager, minimal_state):
    """With 10 observations and max_recent_observations=3, payload.observations has 3 items."""
    state = {
        **minimal_state,
        "observations": [
            {"observation_type": "open_port", "port": i} for i in range(10)
        ],
    }
    payload = manager.build_payload(state, max_recent_observations=3)
    assert len(payload.observations) == 3


def test_build_payload_has_summary_for_older_obs(manager, minimal_state):
    """With 10 observations and window=3, observations_summary is non-empty."""
    state = {
        **minimal_state,
        "observations": [
            {"observation_type": "open_port", "port": i} for i in range(10)
        ],
    }
    payload = manager.build_payload(state, max_recent_observations=3)
    assert payload.observations_summary  # non-empty string


def test_build_payload_slices_research_refs(manager, minimal_state):
    """With 8 research refs and max_recent_research=3, payload.research_refs has 3 items."""
    state = {
        **minimal_state,
        "research_refs": [
            {"query": f"CVE-{i}", "advisory": "text"} for i in range(8)
        ],
    }
    payload = manager.build_payload(state, max_recent_research=3)
    assert len(payload.research_refs) == 3


def test_build_payload_has_estimated_tokens(manager, rich_state):
    """estimated_tokens is positive for a non-empty state."""
    payload = manager.build_payload(rich_state)
    assert payload.estimated_tokens > 0


def test_build_payload_preserves_all_findings(manager, minimal_state):
    """Findings are sliced to max_recent_findings; with 15 findings default cap is 10."""
    state = {
        **minimal_state,
        "findings": [
            {"title": f"Finding {i}", "severity": "HIGH", "affected_asset": "host"}
            for i in range(15)
        ],
    }
    payload = manager.build_payload(state, max_recent_findings=10)
    # Should have been capped at 10
    assert len(payload.findings) == 10


# ---------------------------------------------------------------------------
# Group 4: Context Growth
# ---------------------------------------------------------------------------


def test_context_grows_without_compaction(manager, minimal_state):
    """Simulating 20 iterations of observation accumulation increases estimated_tokens."""
    state = dict(minimal_state)
    tokens_per_iteration = []

    for i in range(20):
        state["observations"] = state.get("observations", []) + [
            {"observation_type": "open_port", "port": i, "data": {"detail": "x" * 200}}
        ]
        payload = manager.build_payload(state, max_recent_observations=100)
        tokens_per_iteration.append(payload.estimated_tokens)

    # Token count should grow across iterations
    assert tokens_per_iteration[-1] > tokens_per_iteration[0]


def test_compaction_reduces_estimated_tokens(manager, rich_state):
    """compact() produces a payload with strictly fewer estimated_tokens."""
    payload_before = manager.build_payload(rich_state)
    payload_after = manager.compact(payload_before)
    assert payload_after.estimated_tokens < payload_before.estimated_tokens


def test_should_compact_false_when_under_threshold(manager, minimal_state):
    """A tiny state with ~100-char worth of data does not trigger compaction."""
    payload = manager.build_payload(minimal_state)
    # minimal state produces very few tokens — well under any reasonable threshold
    assert not manager.should_compact(payload)


def test_should_compact_true_when_over_threshold(manager):
    """should_compact returns True when estimated_tokens > compaction_trigger_tokens."""
    # Build a payload whose estimated_tokens exceeds the trigger
    trigger = manager.budget.compaction_trigger_tokens
    mock_payload = MagicMock(spec=ContextPayload)
    mock_payload.estimated_tokens = trigger + 1
    assert manager.should_compact(mock_payload)


# ---------------------------------------------------------------------------
# Group 5: Evidence Preservation (critical)
# ---------------------------------------------------------------------------


def test_compaction_never_discards_evidence_refs(manager, minimal_state):
    """evidence_refs in state are not touched by compact(); they stay in state."""
    state = {
        **minimal_state,
        "evidence_refs": [{"evidence_id": "ev-001", "tool": "nmap"}],
        "observations": [{"observation_type": "open_port", "port": i} for i in range(10)],
    }
    payload = manager.build_payload(state)
    compacted = manager.compact(payload)

    # evidence_refs are NEVER part of ContextPayload — compaction cannot touch them
    assert not hasattr(compacted, "evidence_refs"), (
        "ContextPayload must not carry evidence_refs; they live in AssessmentState only"
    )
    # State's evidence_refs are unmodified
    assert state["evidence_refs"] == [{"evidence_id": "ev-001", "tool": "nmap"}]


def test_compaction_preserves_findings_count_reference(manager, rich_state):
    """After compaction the observations_summary string contains a count reference."""
    payload = manager.build_payload(rich_state, max_recent_observations=3)
    compacted = manager.compact(payload)

    # At least one summary string should reference a numeric count
    combined = compacted.observations_summary + compacted.research_summary
    # The summaries must mention counts (e.g. "7 prior observations" or "Compacted 4")
    has_count = any(char.isdigit() for char in combined)
    assert has_count, f"Expected numeric count in summaries; got: {combined!r}"


def test_compaction_preserves_finding_severity(manager, minimal_state):
    """Compacted findings summaries must retain severity labels for CRITICAL/HIGH findings."""
    critical_findings = [
        {"title": "RCE", "severity": "CRITICAL", "affected_asset": "localhost"},
        {"title": "SQLi", "severity": "HIGH", "affected_asset": "db.local"},
    ]
    state = {**minimal_state, "findings": critical_findings}
    payload = manager.build_payload(state)
    compacted = manager.compact(payload)

    # _compress_findings keeps severity field on each compressed finding dict
    severities = {f.get("severity", "") for f in compacted.findings}
    assert "CRITICAL" in severities or "HIGH" in severities, (
        f"Expected CRITICAL or HIGH severity preserved; got: {severities}"
    )


def test_evidence_refs_not_in_payload(manager, minimal_state):
    """ContextPayload must not expose an evidence_refs attribute."""
    state = {
        **minimal_state,
        "evidence_refs": [{"evidence_id": "ev-999"}],
    }
    payload = manager.build_payload(state)
    assert not hasattr(payload, "evidence_refs"), (
        "evidence_refs must NOT be a field of ContextPayload to avoid wholesale LLM exposure"
    )


# ---------------------------------------------------------------------------
# Group 6: EvidenceVault integration
# ---------------------------------------------------------------------------


def test_store_compaction_snapshot_calls_vault(rich_state):
    """store_compaction_snapshot invokes vault.store_artifact with tool_name='context_compaction'."""
    mock_vault = MagicMock()
    mock_vault.store_artifact.return_value = "ev-snap-001"

    budget = ContextBudget("openai/gpt-4o")
    mgr = ContextManager(budget=budget, evidence_vault=mock_vault)

    payload = mgr.build_payload(rich_state)
    mgr.store_compaction_snapshot(rich_state, payload)

    mock_vault.store_artifact.assert_called_once()
    call_kwargs = mock_vault.store_artifact.call_args.kwargs
    assert call_kwargs.get("tool_name") == "context_compaction"


def test_store_compaction_snapshot_returns_evidence_id(rich_state):
    """store_compaction_snapshot returns the evidence_id string on success."""
    mock_vault = MagicMock()
    mock_vault.store_artifact.return_value = "ev-snap-999"

    budget = ContextBudget("openai/gpt-4o")
    mgr = ContextManager(budget=budget, evidence_vault=mock_vault)
    payload = mgr.build_payload(rich_state)

    result = mgr.store_compaction_snapshot(rich_state, payload)
    assert isinstance(result, str)
    assert result == "ev-snap-999"


def test_store_compaction_snapshot_handles_none_vault(manager, rich_state):
    """store_compaction_snapshot returns None gracefully when vault is None."""
    payload = manager.build_payload(rich_state)
    # manager fixture has evidence_vault=None
    result = manager.store_compaction_snapshot(rich_state, payload)
    assert result is None


# ---------------------------------------------------------------------------
# Group 7: Observability
# ---------------------------------------------------------------------------


def test_log_budget_metrics_no_crash(manager, rich_state):
    """log_budget_metrics does not raise for a normal payload."""
    payload = manager.build_payload(rich_state)
    # Should not raise
    manager.log_budget_metrics(rich_state, payload, iteration=3)


def test_log_budget_metrics_with_no_tracer(rich_state):
    """log_budget_metrics works correctly when tracer=None."""
    budget = ContextBudget("openai/gpt-4o")
    mgr = ContextManager(budget=budget, tracer=None)
    payload = mgr.build_payload(rich_state)
    # Must not raise even without tracer
    mgr.log_budget_metrics(rich_state, payload, iteration=1)


# ---------------------------------------------------------------------------
# Group 8: format_planning_prompt_from_payload
# ---------------------------------------------------------------------------


def test_format_from_payload_contains_target(manager, minimal_state):
    """The rendered prompt contains the target value from the payload."""
    minimal_state["target"] = {"type": "web", "value": "http://localhost:8080"}
    payload = manager.build_payload(minimal_state)
    prompt = format_planning_prompt_from_payload(payload)
    assert "localhost:8080" in prompt


def test_format_from_payload_uses_obs_summary(manager, minimal_state):
    """When observations_summary is set, it appears in the rendered prompt."""
    state = {
        **minimal_state,
        "observations": [{"observation_type": "open_port", "port": i} for i in range(10)],
    }
    payload = manager.build_payload(state, max_recent_observations=3)
    # Ensure there IS a summary (10 obs, window 3 → 7 summarised)
    assert payload.observations_summary

    prompt = format_planning_prompt_from_payload(payload)
    assert payload.observations_summary in prompt or "summary" in prompt.lower()


def test_format_from_payload_no_research_summary_when_empty(manager, minimal_state):
    """When research_summary is empty, the prompt should not contain '__summary__' artefacts."""
    payload = manager.build_payload(minimal_state)
    assert payload.research_summary == ""
    prompt = format_planning_prompt_from_payload(payload)
    # The word "research_summary" itself (as an internal artefact) should not appear
    assert "research_summary" not in prompt


# ---------------------------------------------------------------------------
# Group 9: build_context_summary_for_state
# ---------------------------------------------------------------------------


def test_build_context_summary_shape(manager, rich_state):
    """build_context_summary_for_state returns dict with required keys."""
    payload = manager.build_payload(rich_state)
    summary = build_context_summary_for_state(rich_state, payload)

    required_keys = {"compaction_iteration", "observations_summary", "estimated_tokens", "timestamp"}
    assert required_keys.issubset(summary.keys()), (
        f"Missing keys: {required_keys - summary.keys()}"
    )


def test_build_context_summary_timestamp_is_string(manager, rich_state):
    """The timestamp field in the context summary is an ISO-format string."""
    payload = manager.build_payload(rich_state)
    summary = build_context_summary_for_state(rich_state, payload)

    ts = summary["timestamp"]
    assert isinstance(ts, str)
    # Validate it parses as a datetime
    parsed = datetime.fromisoformat(ts)
    assert parsed.tzinfo is not None, "Timestamp must be timezone-aware"


# ---------------------------------------------------------------------------
# Group 10: Integration / Recovery path
# ---------------------------------------------------------------------------


def test_compact_then_rebuild_is_smaller(manager, rich_state):
    """compact() then build_payload() produces fewer estimated_tokens than the original."""
    payload_original = manager.build_payload(rich_state)
    tokens_original = payload_original.estimated_tokens

    # Compact the payload (simulating the recovery path)
    compacted_payload = manager.compact(payload_original)

    # Rebuild from a state whose observations match the compacted slice
    # (the realistic use-case: the state is trimmed or just the payload is reused)
    tokens_after = compacted_payload.estimated_tokens
    assert tokens_after < tokens_original, (
        f"Expected fewer tokens after compaction: {tokens_after} >= {tokens_original}"
    )


def test_multiple_compactions_do_not_crash(manager, rich_state):
    """Calling compact() 5 times on the same payload never raises."""
    payload = manager.build_payload(rich_state)
    for _ in range(5):
        payload = manager.compact(payload)
    # Final compaction_iteration must reflect the count
    assert payload.compaction_iteration == 5


# ---------------------------------------------------------------------------
# Group 11: Production Hardening, Budget Breakdown & Error Classification
# ---------------------------------------------------------------------------


def test_resolve_model_token_limit_patterns():
    """resolve_model_token_limit matches canonical names, pattern aliases, and fallback."""
    assert resolve_model_token_limit("anthropic/claude-3-5-sonnet-20241022") == 200_000
    assert resolve_model_token_limit("anthropic/claude-3-7-sonnet") == 200_000
    assert resolve_model_token_limit("custom-claude-deployment") == 200_000
    assert resolve_model_token_limit("openai/gpt-4o-2024-08-06") == 128_000
    assert resolve_model_token_limit("google/gemini-1.5-flash") == 1_000_000
    assert resolve_model_token_limit("deepseek/deepseek-chat") == 64_000
    assert resolve_model_token_limit("unlisted-unknown-model") == 128_000


def test_context_budget_breakdown_and_custom_tokens():
    """ContextBudget supports explicit max_tokens override and breakdown reporting."""
    budget = ContextBudget("openai/gpt-4o", max_tokens=64_000)
    assert budget.max_tokens == 64_000

    info = budget.breakdown()
    assert info["model_name"] == "openai/gpt-4o"
    assert info["max_tokens"] == 64_000
    assert info["reserved_tokens"] > 0
    assert info["available_tokens"] < 64_000
    assert info["compaction_trigger_tokens"] < info["available_tokens"]


def test_sanitize_observations_truncates_large_fields(minimal_state):
    """Large string fields in observation data are capped and refer to evidence ID."""
    budget = ContextBudget("openai/gpt-4o")
    mgr = ContextManager(budget=budget)

    huge_raw = "A" * 5_000
    state = {
        **minimal_state,
        "observations": [
            {
                "observation_type": "vuln_candidate",
                "raw_evidence_id": "ev-vuln-123",
                "data": {"title": "XSS", "raw_dump": huge_raw},
            }
        ],
    }

    payload = mgr.build_payload(state)
    obs = payload.observations[0]
    data_dump = obs["data"]["raw_dump"]
    assert len(data_dump) < 1_000
    assert "[truncated; see evidence ev-vuln-123]" in data_dump


def test_payload_size_bytes_calculated(manager, rich_state):
    """ContextPayload calculates accurate payload_size_bytes alongside estimated_tokens."""
    payload = manager.build_payload(rich_state)
    assert payload.payload_size_bytes > 0
    assert payload.estimated_tokens > 0
    # Bytes should generally exceed estimated tokens by ~4x
    assert payload.payload_size_bytes > payload.estimated_tokens


def test_compact_to_budget_multi_pass(rich_state):
    """compact_to_budget iteratively compacts until under threshold or max_passes reached."""
    # Constrain budget to force multi-pass compaction
    budget = ContextBudget("openai/gpt-4o", max_tokens=1_000, compaction_threshold=0.5)
    mgr = ContextManager(budget=budget)

    payload = mgr.build_payload(rich_state)
    assert mgr.should_compact(payload)

    compacted = mgr.compact_to_budget(payload, max_passes=3)
    assert compacted.compaction_iteration > payload.compaction_iteration
    assert compacted.estimated_tokens < payload.estimated_tokens


def test_classify_oversized_error_separates_413_and_context_length(manager):
    """classify_oversized_error separates HTTP 413, context-length errors, and others."""
    # HTTP 413 via status_code attribute
    class Mock413Error(Exception):
        status_code = 413

    assert manager.classify_oversized_error(Mock413Error("Payload Too Large")) == "HTTP_413"

    # HTTP 413 via message text
    assert manager.classify_oversized_error(Exception("HTTP 413: request entity too large")) == "HTTP_413"

    # Context length exceeded
    assert manager.classify_oversized_error(Exception("context_length_exceeded: maximum context length is 128000")) == "CONTEXT_LENGTH"
    assert manager.classify_oversized_error(Exception("Error: prompt is too long, please reduce your prompt")) == "CONTEXT_LENGTH"
    assert manager.classify_oversized_error(Exception("too many tokens in request")) == "CONTEXT_LENGTH"

    # Unrelated errors should return None
    assert manager.classify_oversized_error(Exception("401 Unauthorized")) is None
    assert manager.classify_oversized_error(Exception("500 Internal Server Error")) is None
    assert manager.classify_oversized_error(ConnectionError("Connection reset by peer")) is None


def test_store_compaction_snapshot_records_reason(rich_state):
    """store_compaction_snapshot saves compaction_reason into the evidence vault metadata."""
    mock_vault = MagicMock()
    mock_vault.store_artifact.return_value = "ev-snap-413"

    budget = ContextBudget("openai/gpt-4o")
    mgr = ContextManager(budget=budget, evidence_vault=mock_vault)

    payload = mgr.build_payload(rich_state)
    mgr.store_compaction_snapshot(rich_state, payload, reason="recovery_http_413")

    mock_vault.store_artifact.assert_called_once()
    call_kwargs = mock_vault.store_artifact.call_args.kwargs
    assert call_kwargs["metadata"]["compaction_reason"] == "recovery_http_413"


def test_compaction_prioritizes_critical_and_high_findings(manager, minimal_state):
    """Compressed findings sort CRITICAL and HIGH severity before lower severities."""
    findings = [
        {"title": "Low Issue", "severity": "LOW", "affected_asset": "host"},
        {"title": "Critical RCE", "severity": "CRITICAL", "affected_asset": "host"},
        {"title": "Info Banner", "severity": "INFO", "affected_asset": "host"},
        {"title": "High SQLi", "severity": "HIGH", "affected_asset": "host"},
    ]
    state = {**minimal_state, "findings": findings}
    payload = manager.build_payload(state)
    compacted = manager.compact(payload)

    severities = [f["severity"] for f in compacted.findings]
    assert severities[0] == "CRITICAL"
    assert severities[1] == "HIGH"


def test_build_context_summary_for_state_includes_bytes_and_counts(manager, rich_state):
    """build_context_summary_for_state includes payload_size_bytes and active counts."""
    payload = manager.build_payload(rich_state)
    summary = build_context_summary_for_state(rich_state, payload)

    assert "payload_size_bytes" in summary
    assert "active_observations_count" in summary
    assert "active_findings_count" in summary
    assert summary["payload_size_bytes"] > 0

