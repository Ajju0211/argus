"""Preflight capability probe node for ARGUS orchestrator (LE-03).

Runs after validate_scope and before recon. Evaluates availability of tool binaries,
pinned templates, ZAP daemon sidecar, and model gateway.
Fails closed with MISSING_CAPABILITY before any network scan if a required
capability is missing. Excludes optional unavailable tools with a warning.
"""

import logging
import shutil
from typing import Any

from core.config import get_settings
from engine.state import AssessmentState

logger = logging.getLogger(__name__)


def check_tool_capabilities(orchestrator: Any) -> list[dict[str, Any]]:
    """Evaluates availability and version of all registered tools (LE-03)."""
    results: list[dict[str, Any]] = []

    # Check all registered tools in the orchestrator registry
    for adapter in orchestrator.tool_registry.list_tools():
        name = adapter.tool_name
        is_avail, reason = adapter.check_availability()
        version: str | None = None

        if hasattr(adapter, "get_nuclei_version"):
            version = adapter.get_nuclei_version()
        elif hasattr(adapter, "client") and hasattr(adapter.client, "get_version"):
            version = adapter.client.get_version()
        elif hasattr(adapter, "get_version"):
            version = adapter.get_version()
        elif name == "nmap":
            bin_path = shutil.which("nmap")
            if bin_path:
                try:
                    import subprocess
                    res = subprocess.run([bin_path, "--version"], capture_output=True, text=True, timeout=2)
                    first = (res.stdout or "").splitlines()[0] if res.stdout else "unknown"
                    version = first.split()[2] if len(first.split()) >= 3 else "unknown"
                except Exception:
                    version = "unknown"

        results.append(
            {
                "tool": name,
                "available": is_avail,
                "version": version,
                "reason": reason,
                "categories": adapter.categories,
                "capabilities": adapter.capabilities,
            }
        )

    return results


def run_preflight_node(state: AssessmentState, orchestrator: Any) -> dict[str, Any]:
    """Executes preflight capability validation node."""
    is_simulated = bool(
        state.get("simulation_mode", False)
        or getattr(orchestrator, "simulation_mode", False)
        or state.get("execution_mode") == "simulation"
        or getattr(orchestrator, "execution_mode", "live") == "simulation"
    )

    if is_simulated:
        sim_caps = [
            {
                "tool": t.get("tool_name", "unknown"),
                "available": True,
                "version": "simulated",
                "reason": "simulation mode active",
                "categories": t.get("categories", []),
                "capabilities": t.get("capabilities", []),
            }
            for t in state.get("available_tools", [])
        ]
        return {
            "capabilities": sim_caps,
            "status": "RUNNING",
        }

    capabilities = check_tool_capabilities(orchestrator)

    # When an injected tool_executor is provided (e.g. test harness / custom runner),
    # tools handled by that executor are considered available.
    has_custom_executor = (
        getattr(orchestrator, "tool_executor", None) is not None
        and getattr(orchestrator, "tool_executor") != getattr(orchestrator, "_default_tool_executor", None)
    )
    if has_custom_executor:
        for cap in capabilities:
            cap["available"] = True
            cap["reason"] = "tool execution provided by injected executor"

    cap_by_tool = {c["tool"]: c for c in capabilities}

    objective = state.get("assessment_objective", {})
    obj_type = str(objective.get("type", "")).lower()

    # Determine required tools dynamically based on objective specification and capabilities
    explicit_tools = objective.get("required_tools")
    required_tools: set[str] = set()
    if explicit_tools:
        if isinstance(explicit_tools, str):
            required_tools.add(explicit_tools.strip().lower())
        elif isinstance(explicit_tools, (list, tuple, set)):
            required_tools.update(str(t).strip().lower() for t in explicit_tools)
    elif obj_type in ("find_cve", "cve_verification", "severity_threshold"):
        has_any_cve_tool = any(
            c.get("available") and ("active_template_check" in c.get("categories", []) or "passive_vuln_scan" in c.get("categories", []))
            for c in capabilities
        )
        if not has_any_cve_tool:
            required_tools.add("nuclei")
    elif obj_type in ("web_crawl", "passive_vuln_scan"):
        has_any_web_tool = any(
            c.get("available") and ("web_crawl" in c.get("categories", []) or "passive_vuln_scan" in c.get("categories", []))
            for c in capabilities
        )
        if not has_any_web_tool:
            required_tools.add("zap")
    elif obj_type in ("discover_services", "network_recon", "port_scan"):
        has_any_recon_tool = any(
            c.get("available") and "network_recon" in c.get("categories", [])
            for c in capabilities
        )
        if not has_any_recon_tool:
            required_tools.add("nmap")
    elif obj_type in ("autonomous_pentest", "dynamic_pentest", "full_lifecycle"):
        # For autonomous pentest, ensure at least one surface discovery or audit capability exists
        has_any_tool = any(c.get("available") for c in capabilities)
        if not has_any_tool:
            required_tools.add("nuclei")

    # If live mode has no nuclei and objective needs CVE verification / severity threshold
    missing_required: list[str] = []
    for req in required_tools:
        cap = cap_by_tool.get(req)
        if not cap or not cap["available"]:
            reason = cap["reason"] if cap else f"Tool '{req}' is not registered"
            missing_required.append(f"{req} ({reason})")

    if missing_required:
        failure_msg = f"MISSING_CAPABILITY: Required tool(s) unavailable for objective '{obj_type}': {', '.join(missing_required)}"
        logger.error(failure_msg)
        return {
            "capabilities": capabilities,
            "status": "FAILED",
            "stop_reason": failure_msg,
            "completion": {
                "is_completed": True,
                "outcome": "FAILED",
                "summary": failure_msg,
                "satisfied_goals": [],
                "verification_evidence_ids": [],
            },
        }

    # Filter available_tools so optional unavailable tools (e.g. ZAP when daemon is down) are excluded
    avail_names = {c["tool"] for c in capabilities if c["available"]}
    filtered_available_tools = [
        t for t in state.get("available_tools", [])
        if t.get("tool_name") in avail_names
    ]

    return {
        "capabilities": capabilities,
        "available_tools": filtered_available_tools,
        "status": "RUNNING",
    }
