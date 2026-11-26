"""Acceptance tests for Report Integrity in Failed and Simulated Runs.

Verifies:
1. Simulated findings: status is SIMULATED_UNVERIFIED, excluded from confirmed counts, severity tables, and risk posture.
2. Failed runs: overall risk posture is 'NOT ASSESSED', no severity rating from unverified data.
3. Budget single source of truth: model_calls == number of telemetry rows.
4. Failure reason: actual failure (exception type and message) recorded, no fabricated 'gateway unavailable'.
5. No '?' values: Step, CVE, CVSS filled from data or field omitted.
6. Category names: normalized to scope-file form (network_recon, active_template_check).
7. Reproduction commands: plain ASCII quotes, parses with shlex.split.
8. Descriptions: replaced with ARGUS wording plus advisory ID reference.
9. Provider chain: prints actual provider/model per call from telemetry.
10. Evidence linking: every evidence item linked to finding or marked unlinked with reason.
"""

import shlex
from datetime import UTC, datetime, timedelta
from typing import Any
from unittest.mock import MagicMock

import pytest

from core.reporting.report_generator import ReportGenerator, normalize_category_name, normalize_reproduction_command
from engine.graph import AssessmentOrchestrator
from packages.contracts.actions import ActionProposal, AssessmentDecision, DecisionType
from packages.contracts.findings import ConfidenceLevel, Finding, SeverityLevel
from packages.contracts.scope import ActionConfig, PortConfig, ScopeDocument, TargetConfig


@pytest.fixture
def test_scope() -> ScopeDocument:
    now = datetime.now(UTC)
    return ScopeDocument(
        schema_version="1.0",
        assessment_id="asm-report-integrity",
        name="Report Integrity Scope",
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
# ITEM 1: SIMULATED FINDINGS & RISK POSTURE
# ==============================================================================


def test_simulated_findings_have_status_simulated_unverified_and_excluded_from_confirmed() -> None:
    """Item 1: Findings produced under simulation have status SIMULATED_UNVERIFIED,

    excluded from confirmed counts, severity tables, and risk posture.
    """
    generator = ReportGenerator()
    sim_state: dict[str, Any] = {
        "assessment_id": "asm-sim-001",
        "status": "SUCCESS",
        "simulation_mode": True,
        "completion": {"outcome": "SUCCESS", "summary": "Simulation completed."},
        "findings": [
            {
                "finding_id": "find-sim-1",
                "title": "Apache Path Traversal",
                "description": "Simulated path traversal vulnerability CVE-2021-41773",
                "severity": "CRITICAL",
                "confidence": "CONFIRMED",  # Incoming raw finding labeled confirmed in sim
                "affected_asset": "192.168.100.5",
                "affected_service": "http",
                "verification_method": "nuclei cve-2021-41773.yaml",
                "evidence_ids": ["ev-sim-01"],
            }
        ],
        "evidence_refs": [
            {"evidence_id": "ev-sim-01", "tool": "nuclei", "sha256": "abcdef0123456789"}
        ],
    }

    report = generator.generate_markdown_report(sim_state, simulation_mode=True)

    # 1. Finding must have status SIMULATED_UNVERIFIED in report, not CONFIRMED
    assert "SIMULATED_UNVERIFIED" in report
    assert "| **CRITICAL** | SIMULATED_UNVERIFIED |" in report

    # 2. Excluded from confirmed counts
    assert "- Confirmed findings: **0**" in report
    assert "- Simulated / unverified findings: **1**" in report

    # 3. Severity table has 0 confirmed findings across all severities
    assert "| CRITICAL | 0 |" in report
    assert "| HIGH | 0 |" in report

    # 4. Risk posture is NOT ASSESSED (not CRITICAL)
    assert "**Overall risk posture:** **NOT ASSESSED**" in report


# ==============================================================================
# ITEM 2: FAILED RUNS RISK POSTURE
# ==============================================================================


def test_failed_runs_overall_risk_posture_is_not_assessed() -> None:
    """Item 2: If outcome is FAILED, overall risk posture = 'NOT ASSESSED'

    and does not derive a rating from unverified data.
    """
    generator = ReportGenerator()
    failed_state: dict[str, Any] = {
        "assessment_id": "asm-fail-002",
        "status": "FAILED",
        "stop_reason": "Process crashed: SIGKILL",
        "completion": {"outcome": "FAILED", "summary": "Assessment aborted due to runner failure."},
        "findings": [
            {
                "finding_id": "find-raw-1",
                "title": "Unverified Crash Finding",
                "severity": "HIGH",
                "confidence": "CONFIRMED",
                "affected_asset": "192.168.100.5",
                "evidence_ids": [],
            }
        ],
    }

    report = generator.generate_markdown_report(failed_state, simulation_mode=False)

    assert "**Overall risk posture:** **NOT ASSESSED**" in report
    assert "- Confirmed findings: **0**" in report
    assert "| HIGH | 0 |" in report
    assert "- Failure reason: `Process crashed: SIGKILL`" in report


# ==============================================================================
# ITEM 3: SINGLE SOURCE OF TRUTH FOR BUDGET & TELEMETRY
# ==============================================================================


def test_model_calls_equals_number_of_telemetry_rows(test_scope: ScopeDocument) -> None:
    """Item 3: Iterations, model calls, tokens come from one counter and

    model_calls == number of Bifrost telemetry rows.
    """
    call_count = 0

    def mock_planner(prompt: str) -> AssessmentDecision:
        nonlocal call_count
        call_count += 1
        if call_count >= 3:
            return AssessmentDecision(
                decision_type=DecisionType.OBJECTIVE_ACHIEVED,
                rationale="Mission objective reached.",
            )
        return AssessmentDecision(
            decision_type=DecisionType.EXECUTE_ACTION,
            proposed_action=ActionProposal(
                action_id=f"act-00{call_count}",
                target_host="192.168.100.5",
                target_port=80,
                tool_name="nmap",
                action_category="network_recon",
                arguments={"target": "192.168.100.5", "ports": "80"},
                rationale="Port probe",
                expected_evidence="Open port detection",
            ),
            rationale="Exploring port 80",
        )

    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=True,
        model_gateway=mock_planner,
    )

    state: dict[str, Any] = {
        "assessment_id": "asm-budget-test",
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
        "discovered_services": [{"port": 80, "service": "http"}],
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
        "budget": {"iterations_used": 0, "model_calls_used": 0, "max_iterations": 10},
        "cancellation": {"is_cancelled": False},
        "recovery": {"consecutive_failures": 0},
        "completion": {"is_completed": False, "outcome": "IN_PROGRESS"},
        "started_at": datetime.now(UTC).isoformat(),
        "deadline_at": None,
        "stop_reason": None,
    }

    # Step 1
    res1 = orchestrator.plan_action_node(state)
    state["budget"] = res1["budget"]
    state["telemetry"] = res1["telemetry"]

    # Step 2
    res2 = orchestrator.plan_action_node(state)
    state["budget"] = res2["budget"]
    state["telemetry"] = res2["telemetry"]

    # Step 3 (Objective achieved)
    res3 = orchestrator.plan_action_node(state)
    state["budget"] = res3["budget"]
    state["telemetry"] = res3["telemetry"]

    # Invariant: model_calls == number of telemetry rows
    telemetry_rows = state["telemetry"]
    model_calls = state["budget"]["model_calls_used"]

    assert len(telemetry_rows) == 3
    assert model_calls == len(telemetry_rows)
    assert state["budget"]["total_tokens_used"] > 0

    # Also verify rendered report matches
    generator = ReportGenerator()
    report = generator.generate_markdown_report(state, simulation_mode=True)
    assert "- Model calls used: 3 of" in report
    assert "| 1 | `simulation` | `mock-planner` |" in report
    assert "| 2 | `simulation` | `mock-planner` |" in report
    assert "| 3 | `simulation` | `mock-planner` |" in report


# ==============================================================================
# ITEM 4: FAILURE REASON
# ==============================================================================


def test_failure_reason_records_actual_exception_without_canned_gateway_unavailable(
    test_scope: ScopeDocument,
) -> None:
    """Item 4: Record the actual failure (exception type and message).

    Do not write 'gateway unavailable' unless that error was actually raised.
    """
    def custom_failing_gateway(prompt: str) -> AssessmentDecision:
        raise ConnectionResetError("TCP socket reset by peer while reading TLS stream")

    orchestrator = AssessmentOrchestrator(
        scope=test_scope,
        simulation_mode=False,
        model_gateway=custom_failing_gateway,
    )

    state: dict[str, Any] = {
        "assessment_id": "asm-failure-reason",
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
        "discovered_services": [],
        "observations": [],
        "research_refs": [],
        "footholds": [],
        "current_strategy": "INITIAL_RECON",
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
        "budget": {"iterations_used": 0, "model_calls_used": 0, "max_iterations": 10},
        "cancellation": {"is_cancelled": False},
        "recovery": {"consecutive_failures": 0},
        "completion": {"is_completed": False, "outcome": "IN_PROGRESS"},
        "started_at": datetime.now(UTC).isoformat(),
        "deadline_at": None,
        "stop_reason": None,
    }

    result = orchestrator.plan_action_node(state)

    assert result["status"] == "FAILED"
    # Must record actual exception type and message
    assert "ConnectionResetError" in result["stop_reason"]
    assert "TCP socket reset by peer" in result["stop_reason"]
    # Must NOT contain 'gateway unavailable' because that was not raised
    assert "gateway unavailable" not in result["stop_reason"].lower()


# ==============================================================================
# ITEM 5: NO '?' VALUES
# ==============================================================================


def test_no_question_mark_values_in_report() -> None:
    """Item 5: Step, CVE, CVSS filled from data or field omitted; no '?' values."""
    generator = ReportGenerator()
    state = {
        "assessment_id": "asm-clean-values",
        "status": "SUCCESS",
        "findings": [
            {
                "finding_id": "find-clean-01",
                "title": "Information Disclosure",
                "severity": "LOW",
                "confidence": "CONFIRMED",
                "affected_asset": "192.168.100.5",
                "affected_service": "http",
                "description": "Server reveals Apache version without CVE",
                "cve": "?",  # Question mark in input data
                "cvss": None,  # Missing CVSS
                "evidence_ids": [],
            }
        ],
        "chain_summary": {
            "authorized": True,
            "max_steps": 3,
            "executed_steps": [
                {
                    "step_index": "?",  # Missing / malformed step
                    "action_id": "act-chain-1",
                    "tool_name": "nuclei",
                    "target_host": "192.168.100.5",
                    "status": "EXECUTED",
                }
            ],
        },
    }

    report = generator.generate_markdown_report(state, simulation_mode=False)

    # Invariant: No '?' values rendered for fields
    assert "- CVE: `?`" not in report
    assert "- CVSS: **?**" not in report
    # Step was filled with index '1', not '?'
    assert "| 1 | `act-chain-1` | nuclei |" in report


# ==============================================================================
# ITEM 6: CATEGORY NAMES NORMALIZED
# ==============================================================================


def test_category_names_normalized_to_scope_file_format() -> None:
    """Item 6: Category names normalize to scope-file form (network_recon, active_template_check)."""
    assert normalize_category_name("recon") == "network_recon"
    assert normalize_category_name("network-recon") == "network_recon"
    assert normalize_category_name("Network Recon") == "network_recon"
    assert normalize_category_name("active_template") == "active_template_check"
    assert normalize_category_name("Active Template Check") == "active_template_check"
    assert normalize_category_name("vuln_scan") == "passive_vuln_scan"

    generator = ReportGenerator()
    state = {
        "assessment_id": "asm-cat-norm",
        "executed_actions": [
            {
                "action_id": "act-norm-1",
                "tool_name": "nmap",
                "action_category": "Network Recon",
                "target_host": "192.168.100.5",
                "target_port": 80,
                "step_index": 1,
            }
        ],
        "blocked_actions": [
            {
                "tool_name": "nuclei",
                "action_category": "active-template",
                "target_host": "192.168.100.99",
                "reason": "Out of scope",
            }
        ],
    }
    report = generator.generate_markdown_report(state, simulation_mode=False)
    assert "| `act-norm-1` | nmap | network_recon | 192.168.100.5 |" in report
    assert "| nuclei | active_template_check | 192.168.100.99 |" in report


# ==============================================================================
# ITEM 7: REPRODUCTION COMMANDS PARSE WITH SHLEX
# ==============================================================================


def test_reproduction_commands_use_ascii_quotes_and_parse_with_shlex() -> None:
    """Item 7: Reproduction commands use plain ASCII quotes and parse with shlex.split."""
    raw_cmd = 'curl -sS -i -X “GET” ‘http://192.168.100.5:8080/icons/.%2e/etc/passwd’'
    cleaned = normalize_reproduction_command(raw_cmd, "192.168.100.5")

    tokens = shlex.split(cleaned)
    assert tokens[0] == "curl"
    assert "“" not in cleaned
    assert "”" not in cleaned
    assert "‘" not in cleaned
    assert "’" not in cleaned

    generator = ReportGenerator()
    state = {
        "assessment_id": "asm-repro-test",
        "findings": [
            {
                "finding_id": "find-repro-1",
                "title": "Apache Path Traversal",
                "severity": "HIGH",
                "affected_asset": "192.168.100.5:8080",
                "reproduction_steps": 'curl -X “GET” "http://192.168.100.5:8080/test"',
            }
        ],
    }
    report = generator.generate_markdown_report(state, simulation_mode=False)
    assert "curl -X" in report
    assert "“" not in report


# ==============================================================================
# ITEM 8: DESCRIPTIONS USE ARGUS WORDING + ADVISORY REF
# ==============================================================================


def test_descriptions_use_argus_wording_plus_advisory_id() -> None:
    """Item 8: Replace upstream advisory text with our wording plus advisory ID reference."""
    generator = ReportGenerator()
    state = {
        "assessment_id": "asm-desc-test",
        "findings": [
            {
                "finding_id": "find-desc-1",
                "title": "Apache HTTP Server Path Traversal",
                "severity": "HIGH",
                "affected_asset": "192.168.100.5",
                "cve": "CVE-2021-41773",
                "description": "Upstream raw text from advisory that should be replaced",
            }
        ],
    }
    report = generator.generate_markdown_report(state, simulation_mode=False)
    assert "ARGUS autonomous verification confirmed" in report
    assert "(Advisory ID: CVE-2021-41773)" in report


# ==============================================================================
# ITEM 9: PROVIDER CHAIN FROM TELEMETRY
# ==============================================================================


def test_provider_chain_prints_actual_provider_and_model_from_telemetry() -> None:
    """Item 9: Prints the actual provider/model per call from telemetry."""
    generator = ReportGenerator()
    state = {
        "assessment_id": "asm-telemetry-test",
        "telemetry": [
            {
                "provider_used": "anthropic",
                "model_used": "claude-3-5-sonnet-20241022",
                "prompt_tokens": 1200,
                "completion_tokens": 150,
                "latency_ms": 780,
                "fallback_triggered": False,
            },
            {
                "provider_used": "openai",
                "model_used": "gpt-4o",
                "prompt_tokens": 1350,
                "completion_tokens": 180,
                "latency_ms": 620,
                "fallback_triggered": True,
            },
        ],
    }
    report = generator.generate_markdown_report(state, simulation_mode=False)
    assert "| 1 | `anthropic` | `claude-3-5-sonnet-20241022` | 1200 | 150 | 780 | False |" in report
    assert "| 2 | `openai` | `gpt-4o` | 1350 | 180 | 620 | True |" in report


# ==============================================================================
# ITEM 10: EVIDENCE LINKING IN APPENDIX
# ==============================================================================


def test_evidence_appendix_links_all_evidence_or_marks_unlinked_with_reason() -> None:
    """Item 10: Every evidence item in appendix is linked to a finding or marked unlinked with reason."""
    generator = ReportGenerator()
    state = {
        "assessment_id": "asm-evidence-link-test",
        "findings": [
            {
                "finding_id": "find-001",
                "title": "SQL Injection",
                "evidence_ids": ["ev-nuclei-sqli"],
            }
        ],
        "evidence_refs": [
            {
                "evidence_id": "ev-nmap-recon",
                "tool": "nmap",
                "sha256": "11112222333344445555666677778888",
            },
            {
                "evidence_id": "ev-nuclei-sqli",
                "tool": "nuclei",
                "sha256": "99998888777766665555444433332222",
            },
            {
                "evidence_id": "ev-zap-baseline",
                "tool": "zap",
                "sha256": "aaaabbbbccccddddeeeeffff00001111",
            },
        ],
    }
    report = generator.generate_markdown_report(state, simulation_mode=False)

    # ev-nuclei-sqli is linked to find-001
    assert "| `ev-nuclei-sqli` | nuclei |" in report
    assert "Linked to `find-001`" in report

    # ev-nmap-recon is marked unlinked with technical purpose
    assert "| `ev-nmap-recon` | nmap |" in report
    assert "Unlinked (Initial reconnaissance baseline / port discovery)" in report

    # ev-zap-baseline is marked unlinked with technical purpose
    assert "| `ev-zap-baseline` | zap |" in report
    assert "Unlinked (Informational security header & spider scan)" in report
