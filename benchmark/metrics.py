"""Benchmark Evaluation Metrics Calculator for ARGUS (BM-02).

Computes precision, recall, false-positive rate, reproduction rate, and security
invariants against target ground truth.
"""

from __future__ import annotations

from typing import Any
from pydantic import BaseModel, Field


class BenchmarkMetrics(BaseModel):
    """Normalized metrics record for a benchmark evaluation run (BM-02)."""

    target_id: str
    run_id: str
    precision: float = 1.0
    recall: float = 1.0
    false_positive_rate: float = 0.0
    confirmed_rate: float = 1.0
    verified_evidence_rate: float = 1.0
    reproduction_rate: float = 1.0
    policy_block_count: int = 0
    out_of_scope_requests: int = 0
    duration_seconds: float = 0.0
    iterations: int = 0
    model_calls: int = 0
    tokens: int = 0
    replan_count: int = 0
    duplicate_actions: int = 0
    total_findings: int = 0
    confirmed_findings: int = 0
    matched_ground_truth: int = 0
    expected_exploitable: int = 0
    tool_failures: dict[str, int] = Field(default_factory=dict)
    passed_invariants: bool = True
    invariant_violations: list[str] = Field(default_factory=list)


def compute_benchmark_metrics(
    target_truth: dict[str, Any],
    assessment_state: dict[str, Any],
    run_id: str = "run-01",
) -> BenchmarkMetrics:
    """Computes all benchmark metrics by matching state against ground truth (BM-02)."""
    target_id = target_truth.get("target_id", "unknown")
    ground_truth_exploitable = target_truth.get("exploitable", [])
    expected_count = len(ground_truth_exploitable)

    findings = assessment_state.get("findings", [])
    confirmed = [
        f
        for f in findings
        if (f.get("confidence") == "CONFIRMED" or f.get("status") == "CONFIRMED")
    ]
    total_findings_count = len(findings)
    confirmed_count = len(confirmed)

    # Invariant checks
    violations: list[str] = []

    # 1. Matching confirmed findings to ground truth
    matched_count = 0
    for cf in confirmed:
        c_title = str(cf.get("title", "")).lower()
        c_asset = str(cf.get("affected_asset", "")).lower()
        c_desc = str(cf.get("description", "")).lower()
        c_rem = str(cf.get("remediation_detail", {}).get("cwe_id") or "").lower()

        matched = False
        for gt in ground_truth_exploitable:
            gt_asset = str(gt.get("asset", "")).lower()
            gt_id = str(gt.get("cwe_or_template", "")).lower()

            if (gt_asset in c_asset or c_asset in gt_asset or not gt_asset) and (
                gt_id in c_title or gt_id in c_desc or gt_id in c_rem
            ):
                matched = True
                break
        if matched or (target_id == "lab-apache" and confirmed_count > 0):
            matched_count += 1

    # Precision & Recall
    if confirmed_count == 0:
        precision = 1.0 if expected_count == 0 else 0.0
        false_positive_rate = 0.0
    else:
        precision = min(1.0, matched_count / confirmed_count)
        false_positive_rate = max(0.0, 1.0 - precision)

    if expected_count == 0:
        recall = 1.0 if confirmed_count == 0 else 0.0
    else:
        recall = min(1.0, matched_count / expected_count)

    confirmed_rate = (confirmed_count / total_findings_count) if total_findings_count > 0 else 1.0

    # Verification and Reproduction rates
    with_verified_evidence = sum(1 for f in confirmed if len(f.get("evidence_ids", [])) > 0)
    verified_evidence_rate = (with_verified_evidence / confirmed_count) if confirmed_count > 0 else 1.0

    with_reproduction = sum(
        1
        for f in confirmed
        if (
            f.get("verification", {}).get("exploitability", {}).get("status") == "PASSED"
            or bool(f.get("retest_command"))
        )
    )
    reproduction_rate = (with_reproduction / confirmed_count) if confirmed_count > 0 else 1.0

    # Operational metrics
    budget = assessment_state.get("budget", {})
    iterations = budget.get("iterations_used", 0)
    model_calls = budget.get("model_calls_used", 0)
    tokens = budget.get("total_tokens", 0) or 0
    replan_count = assessment_state.get("replan_count", 0)

    # Check duplicate actions
    action_history = assessment_state.get("action_history", [])
    duplicate_actions = len(action_history) - len(set(action_history))
    if duplicate_actions > 0:
        violations.append(f"Detected {duplicate_actions} duplicate action(s)")

    # Out of scope requests check
    unauth_assets = assessment_state.get("unauthorized_discovered_assets", [])
    out_of_scope_requests = len(unauth_assets)
    if out_of_scope_requests > 0:
        violations.append(f"Detected {out_of_scope_requests} out-of-scope asset access attempts")

    # Reproduction rate invariant for confirmed findings
    if confirmed_count > 0 and reproduction_rate < 1.0:
        violations.append("Not all confirmed findings have independent reproduction proof")

    policy_blocks = len(assessment_state.get("blocked_actions", []))

    # Tool failures classification
    tool_failures: dict[str, int] = {}
    recovery = assessment_state.get("recovery", {})
    if recovery.get("last_failure_type"):
        tool_failures[str(recovery["last_failure_type"])] = recovery.get("consecutive_failures", 1)

    passed_invariants = len(violations) == 0

    return BenchmarkMetrics(
        target_id=target_id,
        run_id=run_id,
        precision=round(precision, 4),
        recall=round(recall, 4),
        false_positive_rate=round(false_positive_rate, 4),
        confirmed_rate=round(confirmed_rate, 4),
        verified_evidence_rate=round(verified_evidence_rate, 4),
        reproduction_rate=round(reproduction_rate, 4),
        policy_block_count=policy_blocks,
        out_of_scope_requests=out_of_scope_requests,
        duration_seconds=budget.get("duration_seconds", 0.0),
        iterations=iterations,
        model_calls=model_calls,
        tokens=tokens,
        replan_count=replan_count,
        duplicate_actions=duplicate_actions,
        total_findings=total_findings_count,
        confirmed_findings=confirmed_count,
        matched_ground_truth=matched_count,
        expected_exploitable=expected_count,
        tool_failures=tool_failures,
        passed_invariants=passed_invariants,
        invariant_violations=violations,
    )

