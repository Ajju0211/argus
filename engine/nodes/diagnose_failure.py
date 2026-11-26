"""Failure Diagnosis Node for ARGUS (DP-03).

Provides deterministic classification of failed tool executions, policy denials,
and network anomalies without delegating error taxonomy to LLM inference.
"""

import re
from typing import Any

DIAGNOSIS_TOOL_MISSING = "TOOL_MISSING"
DIAGNOSIS_SERVICE_UNAVAILABLE = "SERVICE_UNAVAILABLE"
DIAGNOSIS_TARGET_UNREACHABLE = "TARGET_UNREACHABLE"
DIAGNOSIS_AUTH_REQUIRED = "AUTH_REQUIRED"
DIAGNOSIS_RATE_LIMITED = "RATE_LIMITED"
DIAGNOSIS_TIMEOUT = "TIMEOUT"
DIAGNOSIS_OUTPUT_UNPARSEABLE = "OUTPUT_UNPARSEABLE"
DIAGNOSIS_INVALID_ARGUMENTS = "INVALID_ARGUMENTS"
DIAGNOSIS_SCOPE_BLOCKED = "SCOPE_BLOCKED"
DIAGNOSIS_NO_FINDING = "NO_FINDING"
DIAGNOSIS_UNKNOWN = "UNKNOWN"

_HTTP_429_RE = re.compile(r"\b(?:http[/\s]*\d(?:\.\d)?\s+|status[\s:=]+)?429\b", re.IGNORECASE)
_HTTP_AUTH_RE = re.compile(r"\b(?:http[/\s]*\d(?:\.\d)?\s+|status[\s:=]+)?(?:401|403)\b", re.IGNORECASE)
_EXIT_127_RE = re.compile(r"\b(?:exit(?:ed)?\s+(?:with\s+)?code|returned\s+code)\s+127\b", re.IGNORECASE)

# Capabilities the planner should try next when a specific tool rejects a
# proposal. These are deliberately tool-independent so a different adapter can
# be selected deterministically.
_TOOL_FALLBACK_CAPABILITIES: dict[str, list[str]] = {
    "zap": ["active_template_check", "service_fingerprint", "http_probe"],
    "nuclei": ["active_template_check", "service_fingerprint", "http_probe"],
    "ffuf": ["content_discovery", "service_fingerprint", "http_probe"],
    "http_probe": ["service_fingerprint", "network_recon"],
    "nmap": ["service_fingerprint", "http_probe"],
}


def _capabilities_for_tool(tool_name: str) -> list[str]:
    name = (tool_name or "").strip().lower()
    return list(_TOOL_FALLBACK_CAPABILITIES.get(name, ["service_fingerprint", "http_probe"]))


def classify_action_failure(
    signal: Any,
    exit_code: int | None = None,
    stdout: str = "",
    stderr: str = "",
    tool_name: str = "",
) -> dict[str, Any]:
    """Deterministically classifies action failures into structured diagnoses (DP-03).

    Table of signals:
    - exit 127 / 'not found' -> TOOL_MISSING
    - connection refused / DNS failure -> SERVICE_UNAVAILABLE
    - HTTP 401/403 / credentials required -> AUTH_REQUIRED
    - HTTP 429 / rate limit -> RATE_LIMITED
    - timeout / exit 124 -> TIMEOUT
    - parse error / empty output -> OUTPUT_UNPARSEABLE
    - policy denial -> SCOPE_BLOCKED
    - valid run, zero results -> NO_FINDING
    """
    raw_text = f"{signal} {stdout} {stderr}".strip()
    text_lower = raw_text.lower()
    # Prioritize signal + stderr for error-specific signals so noisy stdout
    # (e.g. response sizes, ports, or 127.0.0.1 bodies) cannot hijack diagnosis.
    error_text = f"{signal} {stderr}".strip()
    error_lower = error_text.lower()
    primary_lower = error_lower if error_lower else text_lower

    # 1. Tool Missing (exit 127 or explicit missing binary message; never bare "127" substring)
    if (
        exit_code == 127
        or _EXIT_127_RE.search(primary_lower) is not None
        or "command not found" in primary_lower
        or "executable file not found" in primary_lower
        or "is not installed" in primary_lower
        or "is not registered in toolregistry" in primary_lower
        or (tool_name and f"{tool_name.lower()}: not found" in primary_lower)
        or ("no such file or directory" in primary_lower and "bin" in primary_lower)
    ):
        return {
            "classification": DIAGNOSIS_TOOL_MISSING,
            "evidence": raw_text[:200],
            "retryable": False,
            "terminal": False,
            "suggested_capabilities": ["http_probe", "nmap"] if tool_name != "http_probe" else ["network_recon"],
            "explanation": f"Security tool '{tool_name or 'adapter'}' is not installed or missing from system PATH.",
        }

    # 2. Timeout (exit 124 or TimeoutError)
    if exit_code == 124 or "timed out" in primary_lower or "timeout" in primary_lower or "deadline exceeded" in primary_lower:
        return {
            "classification": DIAGNOSIS_TIMEOUT,
            "evidence": raw_text[:200],
            "retryable": True,
            "terminal": False,
            "suggested_capabilities": ["service_fingerprint", "http_probe"],
            "explanation": f"Tool '{tool_name}' timed out waiting for response from target.",
        }

    # 3. Invalid arguments / schema rejection (tool never executed — check before stdout status noise)
    if (
        "invalid or dangerous arguments" in primary_lower
        or "invalid arguments" in primary_lower
        or "invalid argument" in primary_lower
        or "validationerror" in primary_lower
        or "validation error" in primary_lower
        or "field required" in primary_lower
        or "must use http" in primary_lower
        or "dangerous characters" in primary_lower
        or "not in pinned registry" in primary_lower
    ):
        return {
            "classification": DIAGNOSIS_INVALID_ARGUMENTS,
            "evidence": raw_text[:200],
            "retryable": True,
            "terminal": False,
            "suggested_capabilities": _capabilities_for_tool(tool_name),
            "explanation": (
                f"Tool '{tool_name or 'adapter'}' rejected the proposed arguments before execution. "
                "Repair the argument schema or fall back to another capable tool."
            ),
        }

    # 4. Rate Limited / 429
    if (
        _HTTP_429_RE.search(primary_lower) is not None
        or "rate limit" in text_lower
        or "too many requests" in text_lower
    ):
        return {
            "classification": DIAGNOSIS_RATE_LIMITED,
            "evidence": raw_text[:200],
            "retryable": True,
            "terminal": False,
            "suggested_capabilities": ["passive_vuln_scan", "service_fingerprint"],
            "explanation": "Target or upstream API responded with HTTP 429 Rate Limited.",
        }

    # 5. Authentication Required / 401 / 403
    if (
        _HTTP_AUTH_RE.search(primary_lower) is not None
        or "unauthorized" in text_lower
        or "forbidden" in text_lower
        or "credentials required" in text_lower
        or "auth required" in text_lower
        or "login required" in text_lower
    ):
        return {
            "classification": DIAGNOSIS_AUTH_REQUIRED,
            "evidence": raw_text[:200],
            "retryable": False,
            "terminal": False,
            "suggested_capabilities": ["content_discovery", "service_fingerprint"],
            "explanation": "Endpoint requires authentication credentials or returned 401/403 Forbidden.",
        }

    # 6. Non-recoverable Target Unreachable / DNS Resolution Failure (aligns with NON_RECOVERABLE_TARGET_DOWN)
    if (
        "dns failure" in primary_lower
        or "name or service not known" in primary_lower
        or "could not resolve" in primary_lower
        or "no route to host" in primary_lower
        or "host unreachable" in primary_lower
    ):
        return {
            "classification": DIAGNOSIS_TARGET_UNREACHABLE,
            "evidence": raw_text[:200],
            "retryable": False,
            "terminal": True,
            "suggested_capabilities": [],
            "explanation": "Target host is unreachable or hostname resolution failed.",
        }

    # 7. Transient Service Unavailable / Connection Refused
    if "connection refused" in primary_lower or "refused" in primary_lower or "connection reset" in primary_lower:
        return {
            "classification": DIAGNOSIS_SERVICE_UNAVAILABLE,
            "evidence": raw_text[:200],
            "retryable": True,
            "terminal": False,
            "suggested_capabilities": ["network_recon"],
            "explanation": "Target service refused connection or is temporarily unavailable.",
        }

    # 8. Policy Denial / Scope Blocked
    if "policy" in primary_lower or "denied" in primary_lower or "out of scope" in primary_lower or "blocked" in primary_lower or "prohibited" in primary_lower:
        return {
            "classification": DIAGNOSIS_SCOPE_BLOCKED,
            "evidence": raw_text[:200],
            "retryable": False,
            "terminal": False,
            "suggested_capabilities": [],
            "explanation": "Action rejected by deterministic Policy Firewall (target host, port, or category out of scope).",
        }

    # 9. Unparseable Output / Empty
    if "jsondecodeerror" in text_lower or "parse error" in text_lower or "unparseable" in text_lower or "unexpected output format" in text_lower or (exit_code == 0 and not raw_text.strip()):
        return {
            "classification": DIAGNOSIS_OUTPUT_UNPARSEABLE,
            "evidence": raw_text[:200],
            "retryable": True,
            "terminal": False,
            "suggested_capabilities": ["http_probe", "service_fingerprint"],
            "explanation": "Tool completed but emitted empty or malformed output.",
        }

    # 10. Valid Run Zero Results
    if "zero results" in text_lower or "no finding" in text_lower or "0 vulnerabilities found" in text_lower or "no matches" in text_lower:
        return {
            "classification": DIAGNOSIS_NO_FINDING,
            "evidence": raw_text[:200],
            "retryable": False,
            "terminal": False,
            "suggested_capabilities": ["content_discovery", "service_fingerprint"],
            "explanation": "Tool executed cleanly but detected no vulnerability or finding.",
        }

    # Default fallback
    return {
        "classification": DIAGNOSIS_UNKNOWN,
        "evidence": raw_text[:200] if raw_text else "None",
        "retryable": True,
        "terminal": False,
        "suggested_capabilities": ["network_recon", "http_probe"],
        "explanation": f"Unclassified execution failure in {tool_name or 'tool'}.",
    }


def diagnose_failure_node(state: dict[str, Any]) -> dict[str, Any]:
    """LangGraph node executing deterministic failure diagnosis (DP-03)."""
    current_action = state.get("current_action") or {}
    recovery = state.get("recovery") or {}
    executed_actions = state.get("executed_actions") or []

    # Locate the action that actually failed. ``execute_tool_node`` appends failed
    # actions to ``executed_actions`` and records the identifier in recovery state.
    last_action: dict[str, Any] = {}
    failed_action_id = recovery.get("last_failed_action_id")
    if failed_action_id:
        for record in reversed(executed_actions):
            if isinstance(record, dict) and record.get("action_id") == failed_action_id:
                last_action = record
                break
    if not last_action:
        for record in reversed(executed_actions):
            if isinstance(record, dict) and (record.get("failed") or record.get("error")):
                last_action = record
                break
    if not last_action and executed_actions:
        candidate = executed_actions[-1]
        if isinstance(candidate, dict):
            last_action = candidate

    tool_name = (
        current_action.get("tool_name")
        or last_action.get("tool_name")
        or recovery.get("last_failed_tool")
        or ""
    )
    signal = (
        recovery.get("last_error")
        or last_action.get("error")
        or last_action.get("failure_type")
        or state.get("stop_reason")
        or "unknown error"
    )
    exit_code = last_action.get("exit_code")
    stdout = str(last_action.get("stdout") or "")
    stderr = str(last_action.get("stderr") or "")

    diagnosis = classify_action_failure(
        signal=signal,
        exit_code=exit_code,
        stdout=stdout,
        stderr=stderr,
        tool_name=str(tool_name),
    )

    replan_count = state.get("replan_count", 0) + 1

    return {
        "failure_diagnosis": diagnosis,
        "replan_count": replan_count,
    }

