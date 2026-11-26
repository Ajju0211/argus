"""Integration tests for ARGUS LangGraph agentic loop Context Management System.

Verifies:
- Context growth and bounding across iterations
- Pre-flight compaction detection
- Automatic recovery from HTTP 413 and context-length errors
- Evidence preservation in AssessmentState and EvidenceVault
- Context summary checkpointing in state
"""

import json
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock

import pytest

from core.evidence.evidence_vault import EvidenceVault
from engine.context_manager import ContextBudget, ContextManager
from engine.graph import AssessmentOrchestrator, create_initial_state
from integrations.bifrost.bifrost_client import BifrostAPIError
from packages.contracts.actions import ActionProposal, AssessmentDecision, DecisionType
from packages.contracts.scope import normalize_scope


@pytest.fixture
def test_scope():
    scope_yaml = """
schema_version: "1.0"
assessment_id: ctx-test-asm
targets:
  allowed_hosts: ["192.168.1.100"]
ports:
  allowed_ports: [80, 443]
actions:
  allowed_categories: ["network_recon", "service_fingerprint", "active_template_check"]
"""
    return normalize_scope(scope_yaml), scope_yaml


def test_orchestrator_preflight_compaction_on_oversized_state(tmp_path: Path, test_scope):
    """When state contains extensive history exceeding budget, preflight compaction fires."""
    scope, scope_raw = test_scope
    vault = EvidenceVault(base_dir=tmp_path / "artifacts")

    state = create_initial_state(
        assessment_id="asm-ctx-preflight",
        target={"type": "web", "value": "http://192.168.1.100:80"},
        objective={"find_cve": True},
        scope=scope,
        scope_yaml_raw=scope_raw,
        max_iterations=3,
    )

    # Inject many observations, research, and findings
    state["observations"] = [
        {"observation_type": "open_port", "port": 80 + i, "target": "192.168.1.100", "data": {"banner": "Apache 2.4"}}
        for i in range(25)
    ]
    state["research_refs"] = [
        {"query": f"CVE-202{i}-test", "advisory": "Vulnerability details advisory text " * 20}
        for i in range(10)
    ]
    state["findings"] = [
        {"title": f"Vuln {i}", "severity": "HIGH", "affected_asset": "192.168.1.100"}
        for i in range(15)
    ]
    state["evidence_refs"] = [
        {"evidence_id": f"ev-{i}", "sha256": "fakehash", "tool": "nmap"}
        for i in range(5)
    ]

    # Model gateway that concludes on step 1
    def mock_gateway(prompt: str) -> AssessmentDecision:
        return AssessmentDecision(
            decision_type=DecisionType.OBJECTIVE_ACHIEVED,
            rationale="Preflight completed with bounded context.",
            completion_summary="Objective met successfully.",
        )

    tight_budget = ContextBudget("openai/gpt-4o", max_tokens=1_000, compaction_threshold=0.5)

    orch = AssessmentOrchestrator(
        scope=scope,
        model_gateway=mock_gateway,
        evidence_vault=vault,
        simulation_mode=True,
        context_budget=tight_budget,
    )

    final_state = orch.run(state)

    # Preflight compaction occurred
    assert final_state["budget"]["context_compaction_count"] >= 1
    assert final_state["budget"]["context_tokens_estimated"] > 0
    assert final_state["budget"]["context_payload_bytes"] > 0

    # Evidence preservation: original state items remain intact
    assert len(final_state["findings"]) == 15
    assert len(final_state["evidence_refs"]) >= 5
    assert any(e["evidence_id"] == "ev-0" for e in final_state["evidence_refs"])

    # Context summary is persisted on state for checkpoints
    assert final_state.get("context_summary") is not None
    assert final_state["context_summary"]["compaction_iteration"] >= 1


def test_orchestrator_recovers_from_http_413(tmp_path: Path, test_scope):
    """When gateway raises HTTP 413, orchestrator compacts aggressively and retries once."""
    scope, scope_raw = test_scope
    vault = EvidenceVault(base_dir=tmp_path / "artifacts")

    state = create_initial_state(
        assessment_id="asm-ctx-413",
        target={"type": "web", "value": "http://192.168.1.100:80"},
        objective={"find_cve": True},
        scope=scope,
        scope_yaml_raw=scope_raw,
        max_iterations=2,
    )

    # Add enough context that compaction makes a noticeable difference
    state["observations"] = [
        {"observation_type": "open_port", "port": 80 + i, "target": "192.168.1.100"}
        for i in range(10)
    ]

    call_count = 0
    prompts_received = []

    def mock_gateway_with_413(prompt: str) -> AssessmentDecision:
        nonlocal call_count
        call_count += 1
        prompts_received.append(prompt)
        if call_count == 1:
            err = BifrostAPIError(
                message="HTTP 413: Request Entity Too Large",
                status_code=413,
                body='{"error": "payload too large"}',
            )
            raise err

        return AssessmentDecision(
            decision_type=DecisionType.OBJECTIVE_ACHIEVED,
            rationale="Recovered from 413 after payload compaction.",
            completion_summary="Objective met after recovery.",
        )

    orch = AssessmentOrchestrator(
        scope=scope,
        model_gateway=mock_gateway_with_413,
        evidence_vault=vault,
        simulation_mode=True,
    )

    final_state = orch.run(state)

    # Gateway was retried via context compaction
    assert call_count >= 2
    # Second prompt was smaller or equal due to compaction
    assert len(prompts_received[1]) <= len(prompts_received[0])

    # Compaction snapshot was stored in vault and count incremented
    assert final_state["budget"]["context_compaction_count"] >= 1


def test_orchestrator_recovers_from_context_length_error(tmp_path: Path, test_scope):
    """When gateway raises context-length error, orchestrator compacts and retries."""
    scope, scope_raw = test_scope
    vault = EvidenceVault(base_dir=tmp_path / "artifacts")

    state = create_initial_state(
        assessment_id="asm-ctx-len",
        target={"type": "web", "value": "http://192.168.1.100:80"},
        objective={"find_cve": True},
        scope=scope,
        scope_yaml_raw=scope_raw,
        max_iterations=2,
    )

    state["observations"] = [
        {"observation_type": "open_port", "port": 80 + i, "target": "192.168.1.100"}
        for i in range(8)
    ]

    call_count = 0

    def mock_gateway_with_context_len(prompt: str) -> AssessmentDecision:
        nonlocal call_count
        call_count += 1
        if call_count == 1:
            raise BifrostAPIError(
                message="context_length_exceeded: maximum context length is 8192",
                status_code=400,
                body='{"error": "context_length_exceeded"}',
            )

        return AssessmentDecision(
            decision_type=DecisionType.OBJECTIVE_ACHIEVED,
            rationale="Recovered after context length compaction.",
            completion_summary="Success after context retry.",
        )

    orch = AssessmentOrchestrator(
        scope=scope,
        model_gateway=mock_gateway_with_context_len,
        evidence_vault=vault,
        simulation_mode=True,
    )

    final_state = orch.run(state)
    assert call_count >= 2
    assert final_state["budget"]["context_compaction_count"] >= 1


def test_orchestrator_handles_unrecoverable_context_error(tmp_path: Path, test_scope):
    """When retry also fails, orchestrator terminates gracefully as FAILED and preserves evidence."""
    scope, scope_raw = test_scope
    vault = EvidenceVault(base_dir=tmp_path / "artifacts")

    state = create_initial_state(
        assessment_id="asm-ctx-unrec",
        target={"type": "web", "value": "http://192.168.1.100:80"},
        objective={"find_cve": True},
        scope=scope,
        scope_yaml_raw=scope_raw,
        max_iterations=2,
    )

    state["findings"] = [{"title": "Important Finding", "severity": "HIGH", "affected_asset": "192.168.1.100"}]
    state["evidence_refs"] = [{"evidence_id": "ev-keep", "sha256": "abc", "tool": "nmap"}]

    def persistently_failing_gateway(prompt: str) -> AssessmentDecision:
        raise BifrostAPIError(
            message="context_length_exceeded permanently",
            status_code=400,
            body='{"error": "context_length_exceeded"}',
        )

    orch = AssessmentOrchestrator(
        scope=scope,
        model_gateway=persistently_failing_gateway,
        evidence_vault=vault,
        simulation_mode=True,
    )

    final_state = orch.run(state)

    # State status safely marked FAILED
    assert final_state["status"] == "FAILED"
    assert "context_length_exceeded" in (final_state.get("stop_reason") or "").lower()

    # Evidence and findings are preserved
    assert any(f["title"] == "Important Finding" for f in final_state["findings"])
    assert any(e["evidence_id"] == "ev-keep" for e in final_state["evidence_refs"])
