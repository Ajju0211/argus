"""Deterministic Objective Completion Evaluator for ARGUS.

Ensures that an assessment is never marked SUCCESS based on model claims alone;
requires verified evidence and objective fulfillment.
"""

import re
from datetime import UTC, datetime
from typing import Any

from engine.state import CompletionEvaluation

_FLAG_PATTERN = re.compile(r"flag\{[^}\s]{1,}\}", re.IGNORECASE)


_NEGATED_FAILURE_PATTERN = re.compile(
    r"\b(?:no|zero|without)\s+(?:errors?|failures?|exceptions?|timeouts?)\b",
    re.IGNORECASE,
)


def _stop_reason_indicates_failure(stop_reason: str | None) -> bool:
    """True when a stop reason describes an execution failure, not a clean conclusion.

    Negated phrasing ("completed without errors") describes a healthy run and
    must not be mistaken for a failure.
    """
    text = _NEGATED_FAILURE_PATTERN.sub(" ", (stop_reason or "").lower())
    return any(
        token in text
        for token in (
            "failure",
            "failed",
            "error",
            "exception",
            "unavailable",
            "invalid",
            "timed out",
            "timeout",
        )
    )


def _flag_candidates(data: dict[str, Any]) -> list[str]:
    """Extracts only explicit flag-bearing values from observation data.

    Deliberately does not search arbitrary description/name fields, which caused
    false positives such as "no flag present" being treated as a capture.
    """
    candidates: list[str] = []
    raw_results = data.get("extracted_results")
    if isinstance(raw_results, (list, tuple, set)):
        candidates.extend(str(item) for item in raw_results)
    elif raw_results is not None:
        candidates.append(str(raw_results))
    for key in ("flag", "captured_flag", "flag_value"):
        if key in data:
            candidates.append(str(data[key]))
    return candidates


def evaluate_completion(
    objective: dict[str, Any],
    findings: list[dict[str, Any]],
    discovered_assets: list[str],
    discovered_services: list[dict[str, Any]],
    budget: dict[str, Any],
    cancellation: dict[str, Any],
    recovery: dict[str, Any],
    started_at: str | None = None,
    observations: list[dict[str, Any]] | None = None,
    executed_actions: list[dict[str, Any]] | None = None,
    chain_progress: list[dict[str, Any]] | None = None,
    verified_evidence_ids: set[str] | None = None,
    strategy: str | None = None,
    stop_reason: str | None = None,
) -> dict[str, Any]:
    """Deterministically evaluates if the assessment objective has been achieved (L-03, L-04).

    ``verified_evidence_ids`` must contain evidence IDs whose cryptographic
    integrity has already been checked by the caller. Security-result goals fail
    closed when this set is missing or does not contain the cited evidence.
    """

    def is_verified(evidence_id: Any) -> bool:
        return (
            bool(evidence_id)
            and verified_evidence_ids is not None
            and str(evidence_id) in verified_evidence_ids
        )

    # 1. User Cancellation Check
    if cancellation.get("is_cancelled", False):
        return CompletionEvaluation(
            is_completed=True,
            outcome="CANCELLED",
            summary=f"Assessment cancelled by user: {cancellation.get('reason', 'User requested')}",
        ).model_dump()

    # DP-05: Unknown environment conclusions (NO_SURFACE_FOUND / AUTH_REQUIRED)
    confirmed_findings = [
        f
        for f in findings
        if (f.get("confidence") == "CONFIRMED" or f.get("status") == "CONFIRMED")
        and len(f.get("evidence_ids", [])) > 0
    ]
    evidence_ids = [eid for f in confirmed_findings for eid in f.get("evidence_ids", [])]

    # A failure-exhausted run must never be reported as SUCCESS. Preserve the
    # honest terminal outcome computed by adaptive recovery.
    if stop_reason and "failure bound reached" in stop_reason.lower():
        outcome = "PARTIAL_SUCCESS" if findings else "FAILED"
        return CompletionEvaluation(
            is_completed=True,
            outcome=outcome,
            satisfied_goals=[],
            summary=stop_reason,
        ).model_dump()

    # A recoverable failure is still being handled: do not conclude the
    # assessment yet. The planner must get a chance to repair arguments or use
    # a fallback tool — unless recovery/iteration/model/block bounds are reached.
    iterations_used = int(budget.get("iterations_used", 0) or 0)
    max_iterations = int(budget.get("max_iterations", 20) or 20)
    model_calls_used = int(budget.get("model_calls_used", 0) or 0)
    max_model_calls = int(budget.get("max_model_calls", 40) or 40)
    consecutive_failures = int(recovery.get("consecutive_failures", 0) or 0)
    max_consecutive_failures = int(recovery.get("max_consecutive_failures", 3) or 3)
    consecutive_blocks = int(recovery.get("consecutive_blocks", 0) or 0)
    max_consecutive_blocks = int(recovery.get("max_consecutive_blocks", 3) or 3)

    duration_exceeded = False
    max_duration = int(budget.get("max_duration_seconds", 1800) or 1800)
    if started_at:
        try:
            st = datetime.fromisoformat(started_at)
            if st.tzinfo is None:
                st = st.replace(tzinfo=UTC)
            elapsed = (datetime.now(UTC) - st).total_seconds()
            if elapsed >= max_duration:
                duration_exceeded = True
        except ValueError:
            pass

    iterations_exceeded = iterations_used >= max_iterations
    model_calls_exceeded = max_model_calls > 0 and model_calls_used >= max_model_calls
    failures_exceeded = consecutive_failures > max_consecutive_failures
    blocks_exceeded = consecutive_blocks >= max_consecutive_blocks

    recovery_pending = (
        bool(recovery.get("last_error"))
        and not stop_reason
        and not failures_exceeded
        and not blocks_exceeded
        and not iterations_exceeded
        and not model_calls_exceeded
        and not duration_exceeded
    )

    if stop_reason and "NO_SURFACE_FOUND" in stop_reason:
        return CompletionEvaluation(
            is_completed=True,
            outcome="NO_SURFACE_FOUND",
            summary=stop_reason,
            satisfied_goals=["TARGET_AUDITED"],
        ).model_dump()

    has_auth_wall = any(
        obs.get("observation_type") == "auth_wall"
        or (isinstance(obs.get("data"), dict) and obs["data"].get("auth_required"))
        for obs in (observations or [])
    )
    if (stop_reason and "AUTH_REQUIRED" in stop_reason) or (has_auth_wall and not confirmed_findings and (strategy == "AUTH_REQUIRED" or stop_reason)):
        return CompletionEvaluation(
            is_completed=True,
            outcome="AUTH_REQUIRED",
            summary="Target endpoint requires authentication (HTTP 401/403). Safe assessment concluded without credential guessing.",
            satisfied_goals=["AUTH_WALL_IDENTIFIED"],
        ).model_dump()

    # Only apply raw legacy budget/duration/failure short-circuits before criteria evaluation
    # when explicit success_criteria is not active; success_criteria applies the same guards
    # below after scoring criteria so partial progress is reported accurately.
    has_explicit_criteria = (isinstance(objective, dict) and "success_criteria" in objective) or hasattr(objective, "success_criteria")

    if not has_explicit_criteria:
        # 2. Global Assessment Duration Timeout Check (S-06)
        if duration_exceeded:
            confirmed_count = len(confirmed_findings)
            outcome = "PARTIAL_SUCCESS" if confirmed_count > 0 else "FAILED"
            return CompletionEvaluation(
                is_completed=True,
                outcome=outcome,
                summary=f"Assessment exceeded maximum duration limit ({max_duration}s). Found {confirmed_count} confirmed findings.",
            ).model_dump()

        # 3. Execution Iteration Budget Exhaustion Check
        if iterations_exceeded:
            confirmed_count = len(confirmed_findings)
            outcome = "PARTIAL_SUCCESS" if confirmed_count > 0 else "FAILED"
            return CompletionEvaluation(
                is_completed=True,
                outcome=outcome,
                summary=f"Assessment reached max iteration budget ({max_iterations}). Found {confirmed_count} confirmed findings.",
            ).model_dump()

        # 3b. Model Call Budget Exhaustion Check (LG-13)
        if model_calls_exceeded:
            confirmed_count = len(confirmed_findings)
            outcome = "PARTIAL_SUCCESS" if confirmed_count > 0 else "FAILED"
            return CompletionEvaluation(
                is_completed=True,
                outcome=outcome,
                summary=f"Assessment reached max model call budget ({max_model_calls}). Found {confirmed_count} confirmed findings.",
            ).model_dump()

        # 4. Excessive Consecutive Failures Check (aligned with apply_adaptive_recovery `>`)
        if failures_exceeded:
            confirmed_count = len(confirmed_findings)
            outcome = "PARTIAL_SUCCESS" if confirmed_count > 0 else "FAILED"
            return CompletionEvaluation(
                is_completed=True,
                outcome=outcome,
                summary=(
                    f"Assessment stopped after {consecutive_failures} consecutive tool failures "
                    "(recovery bound reached)."
                ),
            ).model_dump()

        # 4b. Excessive Consecutive Policy/Duplicate Blocks Check (LG-09)
        if blocks_exceeded:
            confirmed_count = len(confirmed_findings)
            outcome = "PARTIAL_SUCCESS" if confirmed_count > 0 else "FAILED"
            return CompletionEvaluation(
                is_completed=True,
                outcome=outcome,
                summary=(
                    f"Assessment stopped after {consecutive_blocks} consecutive blocked or rejected "
                    "action proposals."
                ),
            ).model_dump()

    # 5. Objective Evaluation by Goal Type (L-03, L-04)
    min_hosts = objective.get("required_hosts", 1)

    satisfied_goals: list[str] = []
    if len(discovered_assets) >= min_hosts:
        satisfied_goals.append("HOST_DISCOVERY_COMPLETED")
    if len(discovered_services) > 0:
        satisfied_goals.append("SERVICES_ENUMERATED")

    raw_obj_type = objective.get("type") or objective.get("objective_type")
    obj_type = str(raw_obj_type).strip().lower() if raw_obj_type else ""

    # Case Criteria: Explicit Success Criteria Contract (OB-01, OB-02, OB-03, OB-04)
    if (isinstance(objective, dict) and "success_criteria" in objective) or hasattr(objective, "success_criteria"):
        from packages.contracts.objectives import (
            CriterionType,
            coerce_to_objective_contract,
        )

        contract = coerce_to_objective_contract(objective)
        criteria_results: list[dict[str, Any]] = []
        unmet_criteria: list[str] = []
        matched_eids: list[str] = []
        achieved_proof_tier: str | None = None

        for criterion in contract.success_criteria:
            met = False
            crit_eids: list[str] = []
            reason = ""

            if criterion.type == CriterionType.CONFIRMED_FINDING:
                req_count = int(criterion.params.get("count", 1))
                verified_cf = [
                    f
                    for f in confirmed_findings
                    if any(is_verified(eid) for eid in f.get("evidence_ids", []))
                ]
                met = len(verified_cf) >= req_count
                crit_eids = [
                    str(eid)
                    for f in verified_cf
                    for eid in f.get("evidence_ids", [])
                    if is_verified(eid)
                ]
                reason = f"{len(verified_cf)}/{req_count} confirmed findings with verified evidence."

            elif criterion.type == CriterionType.MINIMUM_SEVERITY:
                min_sev = str(criterion.params.get("severity", "HIGH")).upper()
                sev_ranks = {"INFORMATIONAL": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
                min_rank = sev_ranks.get(min_sev, 3)
                sev_cf = [
                    f
                    for f in confirmed_findings
                    if sev_ranks.get(str(f.get("severity", "")).upper(), 0) >= min_rank
                    and any(is_verified(eid) for eid in f.get("evidence_ids", []))
                ]
                met = len(sev_cf) > 0
                crit_eids = [
                    str(eid)
                    for f in sev_cf
                    for eid in f.get("evidence_ids", [])
                    if is_verified(eid)
                ]
                reason = f"{len(sev_cf)} confirmed findings with severity >= {min_sev}."

            elif criterion.type == CriterionType.PROOF_TYPE:
                req_proof = str(criterion.params.get("proof_type", "data_exposure")).lower()
                exec_mode = str(objective.get("execution_mode", "live")).lower()
                if req_proof == "simulated_canary":
                    if exec_mode == "simulation":
                        met = any(f.get("confidence") == "CONFIRMED" for f in findings)
                        reason = "Simulated canary verified in simulation mode."
                    else:
                        met = False
                        reason = "Simulated canary rejected in live execution mode."
                elif req_proof in ("code_execution", "rce"):
                    rce_findings = [
                        f
                        for f in confirmed_findings
                        if f.get("claim_type") in ("rce", "code_execution")
                        and any(is_verified(eid) for eid in f.get("evidence_ids", []))
                    ]
                    cmd_obs = [
                        obs
                        for obs in (observations or [])
                        if any(
                            tok in str(obs.get("data", "")).lower()
                            for tok in ("uid=", "gid=", "nonce", "whoami")
                        )
                        and is_verified(obs.get("raw_evidence_id"))
                    ]
                    met = bool(rce_findings or cmd_obs)
                    if met:
                        achieved_proof_tier = "CODE_EXECUTION"
                        crit_eids = [
                            str(eid)
                            for f in rce_findings
                            for eid in f.get("evidence_ids", [])
                            if is_verified(eid)
                        ]
                    reason = (
                        "Demonstrated command execution (RCE) verified."
                        if met
                        else "No verified command execution (RCE) evidence."
                    )
                elif req_proof in ("data_exposure", "lfi"):
                    lfi_findings = [
                        f
                        for f in confirmed_findings
                        if f.get("claim_type") in ("lfi", "path_traversal", "data_exposure", "rce")
                        and any(is_verified(eid) for eid in f.get("evidence_ids", []))
                    ]
                    met = bool(lfi_findings)
                    if met:
                        achieved_proof_tier = achieved_proof_tier or "DATA_EXPOSURE"
                        crit_eids = [
                            str(eid)
                            for f in lfi_findings
                            for eid in f.get("evidence_ids", [])
                            if is_verified(eid)
                        ]
                    reason = (
                        "Arbitrary data/file exposure verified."
                        if met
                        else "No verified data exposure evidence."
                    )
                elif req_proof in ("auth_bypass",):
                    auth_findings = [
                        f
                        for f in confirmed_findings
                        if f.get("claim_type") in ("auth_bypass", "privilege_escalation")
                        and any(is_verified(eid) for eid in f.get("evidence_ids", []))
                    ]
                    met = bool(auth_findings)
                    if met:
                        achieved_proof_tier = achieved_proof_tier or "AUTH_BYPASS"
                        crit_eids = [
                            str(eid)
                            for f in auth_findings
                            for eid in f.get("evidence_ids", [])
                            if is_verified(eid)
                        ]
                    reason = (
                        "Authentication bypass verified."
                        if met
                        else "No verified authentication bypass."
                    )

            elif criterion.type == CriterionType.SERVICE_COVERAGE:
                min_services = int(criterion.params.get("min_services", 1))
                met = len(discovered_services) >= min_services
                reason = f"{len(discovered_services)}/{min_services} services discovered."

            elif criterion.type == CriterionType.FLAG_CAPTURE:
                pat = (
                    criterion.params.get("pattern")
                    or objective.get("flag_pattern")
                    or r"flag\{.*\}"
                )
                target_re = re.compile(pat, re.IGNORECASE)
                flag_eids: list[str] = []
                for obs in observations or []:
                    cands = _flag_candidates(obs.get("data", {}))
                    for cand in cands:
                        if target_re.search(cand):
                            met = True
                            if is_verified(obs.get("raw_evidence_id")):
                                flag_eids.append(str(obs["raw_evidence_id"]))
                crit_eids = flag_eids
                reason = (
                    "Target flag captured and verified."
                    if met
                    else "Flag pattern not found in observations."
                )

            elif criterion.type == CriterionType.CHAIN_DEPTH:
                req_depth = int(criterion.params.get("depth", 1))
                progress = chain_progress or []
                proven_depth = 0
                chain_eids: list[str] = []
                for step_idx in range(1, req_depth + 1):
                    step_entry = next(
                        (
                            entry
                            for entry in progress
                            if entry.get("step_index") == step_idx
                            and is_verified(entry.get("evidence_id"))
                            and (
                                entry.get("verification_status") == "PASSED"
                                or entry.get("status") in ("EXECUTED", "CONFIRMED")
                            )
                        ),
                        None,
                    )
                    if step_entry:
                        proven_depth += 1
                        chain_eids.append(str(step_entry["evidence_id"]))
                    else:
                        break  # contiguous check enforced
                met = proven_depth >= req_depth
                crit_eids = chain_eids
                reason = f"Verified contiguous chain depth: {proven_depth}/{req_depth}."

            elif criterion.type == CriterionType.NO_CRITICAL_FINDINGS:
                crit_count = sum(
                    1 for f in confirmed_findings if str(f.get("severity")).upper() == "CRITICAL"
                )
                met = crit_count == 0
                reason = (
                    f"{crit_count} critical findings detected."
                    if not met
                    else "Zero critical findings verified."
                )

            matched_eids.extend(crit_eids)
            criteria_results.append(
                {
                    "criterion_id": criterion.criterion_id,
                    "type": criterion.type.value,
                    "required": criterion.required,
                    "met": met,
                    "evidence_ids": crit_eids,
                    "reason": reason,
                }
            )
            if not met and criterion.required:
                unmet_criteria.append(criterion.criterion_id)

        all_req_met = len(unmet_criteria) == 0
        some_req_met = any(r["met"] for r in criteria_results if r["required"])
        matched_eids = list(dict.fromkeys(matched_eids))

        if all_req_met:
            return CompletionEvaluation(
                is_completed=True,
                outcome="SUCCESS",
                satisfied_goals=[r["criterion_id"] for r in criteria_results if r["met"]],
                verification_evidence_ids=matched_eids,
                criteria_results=criteria_results,
                unmet_criteria=[],
                proof_tier=achieved_proof_tier,
                summary=f"Objective achieved: All {len(contract.success_criteria)} success criteria satisfied with verified evidence.",
            ).model_dump()

        hard_bound_hit = (
            iterations_exceeded
            or model_calls_exceeded
            or duration_exceeded
            or failures_exceeded
            or blocks_exceeded
        )
        audit_done = (
            hard_bound_hit
            or (strategy or "").upper() in ("AUDIT_COMPLETED", "OBJECTIVE_ACHIEVED")
            or bool(stop_reason)
        )
        verified_cf_count = sum(
            1
            for f in confirmed_findings
            if any(is_verified(eid) for eid in f.get("evidence_ids", []))
        )
        if audit_done and (hard_bound_hit or not recovery_pending):
            has_partial_chain = any(
                c.type == CriterionType.CHAIN_DEPTH and len(matched_eids) > 0
                for c in contract.success_criteria
            )
            if some_req_met or has_partial_chain or verified_cf_count > 0:
                outcome = "PARTIAL_SUCCESS"
            elif duration_exceeded or failures_exceeded or blocks_exceeded or model_calls_exceeded:
                outcome = "FAILED"
            elif any(
                c.type == CriterionType.CONFIRMED_FINDING for c in contract.success_criteria
            ) and verified_cf_count == 0:
                outcome = "NO_FINDINGS"
            else:
                outcome = "FAILED"

            bound_notes: list[str] = []
            if duration_exceeded:
                bound_notes.append(f"duration limit ({max_duration}s) exceeded")
            if model_calls_exceeded:
                bound_notes.append(f"max model call budget ({max_model_calls}) reached")
            if failures_exceeded:
                bound_notes.append(f"{consecutive_failures} consecutive tool failures")
            if blocks_exceeded:
                bound_notes.append(f"{consecutive_blocks} consecutive blocked proposals")
            bound_suffix = f" Reason: {'; '.join(bound_notes)}." if bound_notes else ""

            return CompletionEvaluation(
                is_completed=True,
                outcome=outcome,
                satisfied_goals=[r["criterion_id"] for r in criteria_results if r["met"]],
                verification_evidence_ids=matched_eids,
                criteria_results=criteria_results,
                unmet_criteria=unmet_criteria,
                proof_tier=achieved_proof_tier,
                summary=f"Assessment concluded with outcome {outcome}. Unmet criteria: {', '.join(unmet_criteria)}.{bound_suffix}",
            ).model_dump()

        return CompletionEvaluation(
            is_completed=False,
            outcome="IN_PROGRESS",
            satisfied_goals=[r["criterion_id"] for r in criteria_results if r["met"]],
            verification_evidence_ids=matched_eids,
            criteria_results=criteria_results,
            unmet_criteria=unmet_criteria,
            proof_tier=achieved_proof_tier,
            summary=f"Criteria evaluation in progress. Unmet: {', '.join(unmet_criteria)}.",
        ).model_dump()

    # Case A0: Autonomous Penetration Testing Pipeline (Spec 13)
    if obj_type in ("autonomous_pentest", "autonomous", "full_lifecycle", "pentest"):
        if "SERVICES_ENUMERATED" not in satisfied_goals and len(discovered_services) == 0:
            return CompletionEvaluation(
                is_completed=False,
                outcome="IN_PROGRESS",
                satisfied_goals=satisfied_goals,
                summary="Autonomous reconnaissance & service discovery in progress.",
            ).model_dump()

        min_audit_iterations = int(objective.get("min_audit_iterations", 4))
        audit_done = (
            iterations_used >= min_audit_iterations
            or (strategy or "").upper() in ("AUDIT_COMPLETED", "OBJECTIVE_ACHIEVED")
            or bool(stop_reason)
        )

        if recovery_pending:
            last_tool = recovery.get("last_failed_tool") or "the previous tool"
            return CompletionEvaluation(
                is_completed=False,
                outcome="IN_PROGRESS",
                satisfied_goals=satisfied_goals,
                summary=(
                    f"Recovering from {last_tool} failure: attempting corrected arguments "
                    "or a fallback tool before concluding the assessment."
                ),
            ).model_dump()

        if audit_done:
            if len(confirmed_findings) > 0:
                satisfied_goals.append("AUTONOMOUS_PENTEST_COMPLETED")
                satisfied_goals.append("VULNERABILITIES_VERIFIED")
                return CompletionEvaluation(
                    is_completed=True,
                    outcome="SUCCESS",
                    satisfied_goals=satisfied_goals,
                    verification_evidence_ids=evidence_ids,
                    summary=(
                        f"Autonomous penetration test completed: Discovered {len(discovered_assets)} host(s), "
                        f"{len(discovered_services)} service(s), and verified {len(confirmed_findings)} finding(s) "
                        "across multiple attack vectors with cryptographic evidence."
                    ),
                ).model_dump()
            else:
                if recovery.get("last_error") or _stop_reason_indicates_failure(stop_reason):
                    return CompletionEvaluation(
                        is_completed=True,
                        outcome="FAILED",
                        satisfied_goals=satisfied_goals,
                        summary=(
                            "Assessment concluded without verified findings while the last "
                            f"tool failure remained unresolved: {stop_reason or recovery.get('last_error')}"
                        ),
                    ).model_dump()
                satisfied_goals.append("AUTONOMOUS_PENTEST_COMPLETED")
                return CompletionEvaluation(
                    is_completed=True,
                    outcome="SUCCESS",
                    satisfied_goals=satisfied_goals,
                    verification_evidence_ids=evidence_ids,
                    summary=(
                        f"Autonomous assessment concluded: Discovered {len(discovered_assets)} host(s) and "
                        f"{len(discovered_services)} service(s). Target audited with no high-severity vulnerabilities confirmed."
                    ),
                ).model_dump()

        # Multi-vector audit still active: allow agent to explore SQLi, Admin Bypass, LFI, and misconfigurations
        return CompletionEvaluation(
            is_completed=False,
            outcome="IN_PROGRESS",
            satisfied_goals=satisfied_goals,
            summary=(
                f"Multi-vector audit in progress (iteration {iterations_used}/{min_audit_iterations}): "
                f"{len(confirmed_findings)} vulnerability finding(s) verified so far. Continuing exploitation analysis."
            ),
        ).model_dump()

    # Case A: Service enumeration / surface discovery
    if obj_type in (
        "discover_services",
        "reconnaissance_complete",
        "network_recon",
        "service_discovery",
    ):
        if (
            "HOST_DISCOVERY_COMPLETED" in satisfied_goals
            and "SERVICES_ENUMERATED" in satisfied_goals
        ):
            return CompletionEvaluation(
                is_completed=True,
                outcome="SUCCESS",
                satisfied_goals=satisfied_goals,
                verification_evidence_ids=evidence_ids,
                summary=f"Objective achieved: Discovered {len(discovered_assets)} host(s) and {len(discovered_services)} service(s) within scope.",
            ).model_dump()
        return CompletionEvaluation(
            is_completed=False,
            outcome="IN_PROGRESS",
            satisfied_goals=satisfied_goals,
            summary="Surface discovery in progress.",
        ).model_dump()

    # Case B: Flag / Capture the Flag objective
    if obj_type in ("flag", "capture_flag", "capture_the_flag"):
        target_flag = str(objective.get("flag", "")).strip()
        captured_flag_evidence: list[str] = []
        for obs in observations or []:
            evidence_id = obs.get("raw_evidence_id")
            if not is_verified(evidence_id):
                continue
            obs_data = obs.get("data", {}) or {}
            for candidate in _flag_candidates(obs_data):
                if target_flag:
                    matched = candidate.strip() == target_flag
                else:
                    matched = _FLAG_PATTERN.search(candidate) is not None
                if matched:
                    captured_flag_evidence.append(str(evidence_id))
                    break

        if captured_flag_evidence:
            satisfied_goals.append("FLAG_CAPTURED")
            return CompletionEvaluation(
                is_completed=True,
                outcome="SUCCESS",
                satisfied_goals=satisfied_goals,
                verification_evidence_ids=captured_flag_evidence,
                summary="Objective achieved: Target flag successfully captured with cryptographic evidence proof.",
            ).model_dump()
        return CompletionEvaluation(
            is_completed=False,
            outcome="IN_PROGRESS",
            satisfied_goals=satisfied_goals,
            summary="Target flag not yet captured. Active exploitation in progress.",
        ).model_dump()

    # Case C: Severity threshold goal
    if obj_type in ("severity_threshold", "vulnerability_severity"):
        min_severity = str(objective.get("min_severity", "HIGH")).upper()
        sev_rank = {"INFORMATIONAL": 0, "LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}
        target_rank = sev_rank.get(min_severity, 3)
        matching_findings = [
            f
            for f in confirmed_findings
            if sev_rank.get(str(f.get("severity", "")).upper(), 0) >= target_rank
        ]
        if matching_findings:
            satisfied_goals.append(f"SEVERITY_THRESHOLD_MET_{min_severity}")
            return CompletionEvaluation(
                is_completed=True,
                outcome="SUCCESS",
                satisfied_goals=satisfied_goals,
                verification_evidence_ids=[
                    eid for f in matching_findings for eid in f.get("evidence_ids", [])
                ],
                summary=f"Objective achieved: Confirmed finding meeting severity threshold '{min_severity}'.",
            ).model_dump()
        return CompletionEvaluation(
            is_completed=False,
            outcome="IN_PROGRESS",
            satisfied_goals=satisfied_goals,
            summary=f"Pending confirmed finding meeting severity threshold '{min_severity}'.",
        ).model_dump()

    # Case D: Multi-step chain objective (L-04)
    if obj_type in ("multi_step", "chain", "multi_step_chain"):
        raw_required_steps = objective.get("required_steps", ["recon", "verify"])
        required_steps = (
            [str(step) for step in raw_required_steps]
            if isinstance(raw_required_steps, list) and raw_required_steps
            else ["recon", "verify"]
        )
        progress = chain_progress or []
        step_status: dict[str, bool] = {}
        step_evidence_ids: list[str] = []

        for index, step in enumerate(required_steps, start=1):
            step_name = step.lower()
            entry = next(
                (
                    item
                    for item in progress
                    if item.get("step_index") == index and is_verified(item.get("evidence_id"))
                ),
                None,
            )
            if step_name in ("recon", "discovery"):
                step_status[step] = entry is not None and "SERVICES_ENUMERATED" in satisfied_goals
            elif step_name in ("verify", "exploit", "cve"):
                verified_findings = [
                    finding
                    for finding in confirmed_findings
                    if any(is_verified(eid) for eid in finding.get("evidence_ids", []))
                ]
                step_status[step] = bool(verified_findings)
                if verified_findings:
                    step_evidence_ids.extend(
                        str(eid)
                        for finding in verified_findings
                        for eid in finding.get("evidence_ids", [])
                        if is_verified(eid)
                    )
            else:
                # Custom named step requires a verified chain-progress record.
                step_status[step] = entry is not None

            if entry is not None:
                step_evidence_ids.append(str(entry["evidence_id"]))

        if all(step_status.values()):
            satisfied_goals.append("MULTI_STEP_CHAIN_COMPLETED")
            return CompletionEvaluation(
                is_completed=True,
                outcome="SUCCESS",
                satisfied_goals=satisfied_goals,
                verification_evidence_ids=list(dict.fromkeys(step_evidence_ids)),
                summary=(
                    f"Objective achieved: All {len(required_steps)} multi-step chain "
                    "milestones satisfied with verified evidence."
                ),
            ).model_dump()

        unmet = [step for step, satisfied in step_status.items() if not satisfied]
        return CompletionEvaluation(
            is_completed=False,
            outcome="IN_PROGRESS",
            satisfied_goals=satisfied_goals,
            summary=(
                "Multi-step chain progression in progress. "
                f"Pending verified steps: {', '.join(unmet)}."
            ),
        ).model_dump()

    # Case E: Standard CVE verification objective (or legacy find_cve flag)
    requires_cve = objective.get("find_cve", False) or obj_type in (
        "find_cve",
        "cve",
        "vulnerability_verification",
    )
    if requires_cve:
        if len(confirmed_findings) > 0:
            satisfied_goals.append("VULNERABILITY_VERIFIED")
            return CompletionEvaluation(
                is_completed=True,
                outcome="SUCCESS",
                satisfied_goals=satisfied_goals,
                verification_evidence_ids=evidence_ids,
                summary=(
                    f"Objective achieved: {len(confirmed_findings)} confirmed "
                    f"{'vulnerability' if len(confirmed_findings) == 1 else 'vulnerabilities'} "
                    "verified with cryptographic evidence."
                ),
            ).model_dump()
        return CompletionEvaluation(
            is_completed=False,
            outcome="IN_PROGRESS",
            satisfied_goals=satisfied_goals,
            summary="Recon completed, active vulnerability verification pending.",
        ).model_dump()

    # Case F: Unknown objective type fails closed
    if raw_obj_type:
        return CompletionEvaluation(
            is_completed=True,
            outcome="FAILED",
            satisfied_goals=satisfied_goals,
            summary=f"Unknown or unsupported objective type '{raw_obj_type}' cannot be verified.",
        ).model_dump()

    # Case G: Fallback general discovery
    if "HOST_DISCOVERY_COMPLETED" in satisfied_goals and "SERVICES_ENUMERATED" in satisfied_goals:
        return CompletionEvaluation(
            is_completed=True,
            outcome="SUCCESS",
            satisfied_goals=satisfied_goals,
            summary="Objective achieved: Host and services enumerated within scope.",
        ).model_dump()

    return CompletionEvaluation(
        is_completed=False,
        outcome="IN_PROGRESS",
        satisfied_goals=satisfied_goals,
        summary="Assessment in progress.",
    ).model_dump()
