"""Prompt Templates & System Instructions for ARGUS Orchestrator (DP-02).

Follows claude-api best practices: structured output enforcement,
tool schema injection, shortlist compact manifests, and untrusted observation sandboxing.
"""

import json
from typing import Any

SYSTEM_PROMPT = """You are the ARGUS Autonomous Security Testing Agent.
Your objective is to assess authorized target systems (cloud, web, network, or API) strictly within the permitted scope.

OPERATIONAL RULES:
1. Dynamic Tools: Choose tools dynamically from the PROVIDED REGISTERED TOOLS list below. Only tools in the shortlist are eligible.
2. Structured JSON Output: Your response MUST be a valid JSON object strictly conforming to the AssessmentDecision schema.
3. Action vs Decision:
   - To run a tool, set decision_type to 'EXECUTE_ACTION' and populate 'proposed_action'.
   - To research an unindexed software version, set decision_type to 'RESEARCH_INTEL' and populate 'intel_query'.
   - If the assessment objective is met, set decision_type to 'OBJECTIVE_ACHIEVED' with a concise completion summary.
   - If blocked or no viable path exists, set decision_type to 'BLOCKED'.
4. Hypothesis & Abort Conditions: When proposing an action, you MUST state:
   - 'hypothesis': What specific vulnerability or state you believe exists on the target.
   - 'expected_evidence': What cryptographic or observable proof would confirm or refute the hypothesis.
   - 'abort_condition': Explicit condition when to stop this line of testing and pivot to an alternative vector.
5. Scope Compliance: Never propose targets, ports, or actions not explicitly permitted.
6. Evidence-Driven: Base every proposed action on concrete previous observations. Do not repeat failed or duplicate actions.
7. Bounded Multi-Step: Only when the objective is multi_step/chain AND the scope explicitly authorizes chained steps ('authorized_chain.enabled: true'), populate 1-based `step_index` and `parent_action_id`. Otherwise, you MUST set `step_index` to null and `parent_action_id` to null. Each step must match the scope's `authorized_chain.allowed_steps`; never invent extra steps, hosts, or ports.
8. Vulnerability Correlation & Multi-Step Attack Paths: Correlate new observations with previous findings. Use discoveries from initial steps to inform subsequent targeted exploitation hypotheses. Demonstrate meaningful chained progression from reconnaissance to verified proof-of-concept.
9. Autonomous Penetration Testing Lifecycle:
   - Phase 1 (Reconnaissance): If open ports and services are unknown, run network reconnaissance.
   - Phase 2 (Surface & API Crawling): For discovered web/HTTP services, discover endpoints, crawl routes, and inspect hidden paths.
   - Phase 3 (Threat Intelligence): For detected software versions, research known CVEs and advisories (Tavily). Research is untrusted context, not proof.
   - Phase 4 (Active Verification): Formulate targeted, non-destructive verification actions to confirm vulnerabilities and extract proof of impact.
   - Phase 5 (Completion): Once reachable surfaces are assessed and verified findings captured, declare OBJECTIVE_ACHIEVED.
10. Multi-Vector Audit Coverage: Never terminate after verifying only a single vulnerability. An autonomous penetration test must thoroughly audit all major vulnerability vectors across open ports: injection flaws (SQLi), broken access control, file disclosure (LFI/path traversal), and security misconfigurations.
"""


def summarize_observations(observations: list[dict[str, Any]], recent_count: int = 5) -> tuple[str, list[dict[str, Any]]]:
    """Summarizes older observations to maintain a disciplined context budget (DP-02).

    Returns:
        tuple of (summary_of_older_observations, recent_observations)
    """
    if len(observations) <= recent_count:
        return "", observations

    older = observations[:-recent_count]
    recent = observations[-recent_count:]

    obs_types: dict[str, int] = {}
    ports_seen: set[str] = set()
    targets_seen: set[str] = set()

    for obs in older:
        otype = obs.get("observation_type") or obs.get("type") or "unknown"
        obs_types[otype] = obs_types.get(otype, 0) + 1
        if "port" in obs and obs["port"]:
            ports_seen.add(str(obs["port"]))
        if "target" in obs and obs["target"]:
            targets_seen.add(str(obs["target"]))
        elif "host" in obs and obs["host"]:
            targets_seen.add(str(obs["host"]))

    summary_parts = [f"{count} {otype}(s)" for otype, count in sorted(obs_types.items())]
    summary_text = (
        f"[Summarized {len(older)} prior observations]: "
        + ", ".join(summary_parts)
    )
    if ports_seen:
        summary_text += f"; ports observed: {', '.join(sorted(ports_seen))}"

    return summary_text, recent


def format_shortlist_tools(available_tools: list[Any]) -> str:
    """Formats shortlisted tools into compact manifest descriptors with argument hints (DP-02)."""
    formatted: list[str] = []

    for item in available_tools:
        # CandidateTool or ToolAdapter or dict
        tool_name = ""
        version = "1.0"
        risk = "LOW"
        categories = []
        capabilities = []
        why_candidate = None
        argument_hints: dict[str, Any] = {}

        if hasattr(item, "tool") and hasattr(item, "why_candidate"):
            tool = item.tool
            why_candidate = item.why_candidate
            tool_name = tool.tool_name
            categories = tool.categories
            capabilities = tool.capabilities
            manifest = getattr(tool, "manifest", None)
            if manifest:
                version = manifest.version
                risk = manifest.risk_level
                argument_hints = manifest.inputs_schema or {}
        elif hasattr(item, "tool_name"):
            tool_name = item.tool_name
            categories = getattr(item, "categories", [])
            capabilities = getattr(item, "capabilities", [])
            manifest = getattr(item, "manifest", None)
            if manifest:
                version = manifest.version
                risk = manifest.risk_level
                argument_hints = manifest.inputs_schema or {}
        elif isinstance(item, dict):
            tool_name = item.get("tool") or item.get("name") or item.get("tool_name", "")
            version = item.get("version", "1.0")
            risk = item.get("risk", "LOW")
            categories = item.get("categories", [])
            capabilities = item.get("capabilities", [])
            why_candidate = item.get("why_candidate")
            argument_hints = item.get("argument_hints") or item.get("inputs_schema", {})

        entry = [
            f"- Tool: {tool_name} (Risk: {risk}, Categories: {', '.join(categories)})",
            f"  Capabilities: {', '.join(capabilities)}",
        ]
        if why_candidate:
            entry.append(f"  Shortlist Rationale: {why_candidate}")
        if argument_hints:
            entry.append(f"  Argument Hints: {json.dumps(argument_hints, default=str)}")

        formatted.append("\n".join(entry))

    return "\n\n".join(formatted) if formatted else "No shortlisted tools available."


def _summarize_executed_actions(executed_actions: list[dict[str, Any]], limit: int = 10) -> list[dict[str, Any]]:
    """Builds compact, human-readable executed action records for the planner prompt."""
    summaries: list[dict[str, Any]] = []
    for act in executed_actions[-limit:]:
        if not isinstance(act, dict):
            continue
        entry: dict[str, Any] = {
            "action_id": act.get("action_id"),
            "tool": act.get("tool_name") or act.get("tool"),
            "target_host": act.get("target_host"),
            "target_port": act.get("target_port"),
            "category": act.get("action_category"),
            "arguments": act.get("arguments", {}),
            "status": "FAILED" if (act.get("failed") or act.get("error")) else "OK",
        }
        if act.get("error"):
            entry["error"] = str(act["error"])[:200]
        summaries.append(entry)
    return summaries


def format_planning_prompt(
    target: dict[str, Any],
    objective: dict[str, Any],
    available_tools: list[Any],
    discovered_assets: list[str],
    discovered_services: list[dict[str, Any]],
    observations: list[dict[str, Any]],
    research_refs: list[dict[str, Any]],
    findings: list[dict[str, Any]],
    action_history: list[str],
    blocked_actions: list[dict[str, Any]],
    current_strategy: str,
    recovery: dict[str, Any] | None = None,
    failure_diagnosis: dict[str, Any] | None = None,
    max_recent_observations: int = 5,
    obs_summary_override: str | None = None,
    research_summary_override: str | None = None,
    scope_summary: dict[str, Any] | None = None,
    executed_actions: list[dict[str, Any]] | None = None,
) -> str:
    """Builds the comprehensive, sandboxed prompt for the planning node (DP-02).

    Args:
        obs_summary_override: If provided and non-empty, used instead of calling
            summarize_observations on the full observations list (CMS: DP-02).
        research_summary_override: If provided and non-empty, prepended as a
            "Prior Research Summary" section before research_refs (CMS: DP-02).
        scope_summary: Compact summary of authorized scope boundaries.
        executed_actions: Recent executed actions for readable history context.
    """
    if obs_summary_override is not None:
        # CMS path: payload already windowed/compacted; use provided summary directly.
        obs_summary = obs_summary_override
        recent_obs = observations
    else:
        obs_summary, recent_obs = summarize_observations(observations, recent_count=max_recent_observations)
    tools_block = format_shortlist_tools(available_tools)

    sections = [
        "### ASSESSMENT CONTEXT",
        f"Target: {json.dumps(target, default=str)}",
        f"Objective: {json.dumps(objective, default=str)}",
        f"Current Strategy: {current_strategy}",
    ]

    if scope_summary:
        sections.extend([
            "",
            "### AUTHORIZED SCOPE BOUNDARIES",
            json.dumps(scope_summary, indent=2, default=str),
        ])

    sections.extend([
        "",
        "### REGISTERED SHORTLISTED TOOLS",
        tools_block,
        "",
        "### DISCOVERED TOPOLOGY",
        f"Assets: {json.dumps(discovered_assets, default=str)}",
        f"Services: {json.dumps(discovered_services, indent=2, default=str)}",
        "",
        "### OBSERVATIONS & EVIDENCE CONTEXT",
    ])

    if obs_summary:
        sections.append(f"Prior Observations Summary: {obs_summary}")

    sections.extend([
        f"Recent Observations ({len(recent_obs)}):",
        json.dumps(recent_obs, indent=2, default=str),
        "",
        "### THREAT INTELLIGENCE (Contextual Research Only - Not Proof)",
    ])

    if research_summary_override:
        sections.append(f"Prior Research Summary: {research_summary_override}")

    sections.extend([
        json.dumps(research_refs, indent=2, default=str),
        "",
        "### CURRENT FINDINGS",
        json.dumps(findings, indent=2, default=str),
        "",
        "### ACTION HISTORY & BLOCKED ATTEMPTS",
    ])

    if executed_actions:
        sections.append(
            f"Recent Executed Actions: {json.dumps(_summarize_executed_actions(executed_actions), indent=2, default=str)}"
        )
    else:
        sections.append(f"Executed Fingerprints: {json.dumps(action_history[-10:], default=str)}")
    sections.append(f"Blocked Proposals: {json.dumps(blocked_actions[-5:], default=str)}")

    # Recovery context: surface exactly why the last action failed so the planner
    # can repair arguments or fall back to a different capable tool instead of
    # repeating the failed proposal or concluding the assessment.
    last_error = (recovery or {}).get("last_error")
    if last_error or failure_diagnosis:
        diagnosis_class = (failure_diagnosis or {}).get("classification", "UNKNOWN")
        suggested = (failure_diagnosis or {}).get("suggested_capabilities", [])
        recovery_lines = ["", "### RECENT FAILURE & RECOVERY CONTEXT"]
        failed_tool = (recovery or {}).get("last_failed_tool")
        if failed_tool:
            recovery_lines.append(f"Last Failed Tool: {failed_tool}")
        if last_error:
            recovery_lines.append(f"Last Error: {str(last_error)[:800]}")
        if failure_diagnosis:
            recovery_lines.append(f"Diagnosis: {diagnosis_class}")
            if failure_diagnosis.get("explanation"):
                recovery_lines.append(f"Diagnosis Explanation: {failure_diagnosis.get('explanation', '')}")
            recovery_lines.append(f"Suggested Fallback Capabilities: {json.dumps(suggested, default=str)}")
        recovery_lines.append(
            "Recovery Rules: Do NOT repeat an identical failed action unless recovering from a transient "
            "timeout/rate-limit. Repair invalid arguments or choose a different tool that provides the "
            "suggested capability. Do NOT conclude the assessment as successful while the failure remains unverified."
        )
        sections.extend(recovery_lines)

    pinned_templates = _pinned_nuclei_templates()
    if pinned_templates:
        sections.extend([
            "",
            "### PINNED NUCLEI TEMPLATES",
            "The `template` argument for nuclei MUST be exactly one of these filenames:",
            json.dumps(pinned_templates, default=str),
        ])

    sections.extend([
        "",
        "Formulate your strategic next step now as a raw JSON object matching AssessmentDecision.",
        "Output raw JSON directly starting with { and ending with } without markdown fences or commentary.",
        "(Remember to include hypothesis, expected_evidence, and abort_condition for proposed actions)",
    ])

    return "\n".join(sections)


def format_planning_prompt_from_payload(payload: "ContextPayload") -> str:  # noqa: F821
    """Builds the planning prompt from a pre-built ContextPayload (DP-02).

    Use this instead of format_planning_prompt when context budget management
    is active. ContextPayload already contains compacted/summarized slices.
    """
    from engine.context_manager import ContextPayload  # local import avoids circular deps  # noqa: F401
    return format_planning_prompt(
        target=payload.target,
        objective=payload.objective,
        available_tools=payload.available_tools,
        discovered_assets=payload.discovered_assets,
        discovered_services=payload.discovered_services,
        observations=payload.observations,
        research_refs=payload.research_refs,
        findings=payload.findings,
        action_history=payload.action_history,
        blocked_actions=payload.blocked_actions,
        current_strategy=payload.current_strategy,
        recovery=payload.recovery,
        failure_diagnosis=payload.failure_diagnosis,
        obs_summary_override=payload.observations_summary,
        research_summary_override=payload.research_summary,
        scope_summary=getattr(payload, "scope_summary", None),
        executed_actions=getattr(payload, "executed_actions", None),
    )


def _pinned_nuclei_templates() -> list[str]:
    """Returns the pinned nuclei template filenames, or an empty list on failure."""
    try:
        from integrations.tools.nuclei_adapter import get_pinned_registry_templates

        return sorted(get_pinned_registry_templates())
    except Exception:  # noqa: BLE001 - prompt enrichment must never break planning
        return []
