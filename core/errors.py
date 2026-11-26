"""Failure Classification and Remediation Guidance for ARGUS.

Failures are classified by *source* as well as by their message.  A tool
subprocess timeout, a Bifrost outage, an invalid planner response, a dead target
and a policy denial are five different failures and must remain distinguishable
in the dashboard, event feed and resume flow.
"""

from enum import Enum
import re
from typing import Any


class FailureCode(str, Enum):
    """Deterministic failure codes for upstream errors."""

    # AI gateway / planner
    LLM_QUOTA_EXHAUSTED = "LLM_QUOTA_EXHAUSTED"
    LLM_AUTH_INVALID = "LLM_AUTH_INVALID"
    LLM_UNREACHABLE = "LLM_UNREACHABLE"
    PLANNER_FAILURE = "PLANNER_FAILURE"
    # Tool execution
    TOOL_TIMEOUT = "TOOL_TIMEOUT"
    TOOL_NOT_FOUND = "TOOL_NOT_FOUND"
    TOOL_EXECUTION_ERROR = "TOOL_EXECUTION_ERROR"
    # Target / scope
    TARGET_UNREACHABLE = "TARGET_UNREACHABLE"
    TARGET_AUTH_REQUIRED = "TARGET_AUTH_REQUIRED"
    POLICY_DENIED = "POLICY_DENIED"
    UNKNOWN = "UNKNOWN"


class FailureSource(str, Enum):
    """Where a failure originated; disambiguates identical error text."""

    GATEWAY = "gateway"
    PLANNER = "planner"
    TOOL = "tool"
    TARGET = "target"
    POLICY = "policy"
    UNKNOWN = "unknown"


class ToolTimeoutError(TimeoutError):
    """Raised when a security tool execution exceeds its timeout threshold (Item 5)."""


# Resumable codes permitted for checkpoint continuation (Item 3)
RESUMABLE_FAILURE_CODES = frozenset(
    {
        FailureCode.LLM_QUOTA_EXHAUSTED.value,
        FailureCode.LLM_UNREACHABLE.value,
        FailureCode.PLANNER_FAILURE.value,
        FailureCode.TOOL_TIMEOUT.value,
        FailureCode.TOOL_NOT_FOUND.value,
        FailureCode.TARGET_UNREACHABLE.value,
        FailureCode.UNKNOWN.value,
    }
)


_RECOMMENDED_STEPS: dict[str, list[str]] = {
    FailureCode.LLM_QUOTA_EXHAUSTED.value: [
        "Wait for your LLM quota or rate-limit window to reset.",
        "Configure another model provider in Bifrost (e.g. OpenAI, Anthropic, or local model).",
        "Resume the assessment later using the Resume button once quota is available.",
    ],
    FailureCode.LLM_AUTH_INVALID.value: [
        "Verify your LLM API credentials or ARGUS_BIFROST_API_KEY.",
        "Check provider permissions and virtual key validity.",
        "Restart the service with updated credentials.",
    ],
    FailureCode.LLM_UNREACHABLE.value: [
        "Check network connectivity to the model gateway or Bifrost proxy.",
        "Ensure the Bifrost container/service is running and healthy.",
        "Resume the assessment once connectivity is restored.",
    ],
    FailureCode.PLANNER_FAILURE.value: [
        "Inspect the planner response schema and configured model instructions.",
        "Verify the selected model returns a valid AssessmentDecision payload.",
        "Resume the assessment once planner output validation is fixed.",
    ],
    FailureCode.TOOL_TIMEOUT.value: [
        "Inspect target network latency and the affected tool's execution timeout.",
        "Check the execution environment diagnosis and use a capable fallback tool.",
        "Resume the assessment after the affected branch has been repaired.",
    ],
    FailureCode.TOOL_NOT_FOUND.value: [
        "Install missing security tools (e.g., nmap, nuclei) in the host or container environment.",
        "Verify tool executables are present in the system PATH.",
    ],
    FailureCode.TOOL_EXECUTION_ERROR.value: [
        "Inspect the failed tool's stderr and adapter arguments.",
        "Repair the proposed arguments or choose another capable tool.",
    ],
    FailureCode.TARGET_UNREACHABLE.value: [
        "Verify the target host is running and reachable from the assessment worker.",
        "Check DNS, routing and firewall rules for the authorized target.",
        "Resume the assessment once connectivity is restored.",
    ],
    FailureCode.TARGET_AUTH_REQUIRED.value: [
        "Provide authorized credentials for the target endpoint if testing permits it.",
        "Continue with passive checks that do not require authentication.",
    ],
    FailureCode.POLICY_DENIED.value: [
        "Review the target scope configuration to confirm authorized hosts, ports, and action categories.",
        "Update the scope definition if testing against additional endpoints is intended.",
    ],
    FailureCode.UNKNOWN.value: [
        "Review diagnostic logs and trace details for the root cause.",
        "Check system resources and resume the assessment if the error was transient.",
    ],
}


# Deterministic diagnosis (DP-03) -> dashboard failure code.
_DIAGNOSIS_FAILURE_CODES: dict[str, str] = {
    "TOOL_MISSING": FailureCode.TOOL_NOT_FOUND.value,
    "TIMEOUT": FailureCode.TOOL_TIMEOUT.value,
    "SCOPE_BLOCKED": FailureCode.POLICY_DENIED.value,
    "TARGET_UNREACHABLE": FailureCode.TARGET_UNREACHABLE.value,
    "AUTH_REQUIRED": FailureCode.TARGET_AUTH_REQUIRED.value,
    "SERVICE_UNAVAILABLE": FailureCode.TARGET_UNREACHABLE.value,
    "RATE_LIMITED": FailureCode.TOOL_EXECUTION_ERROR.value,
    "OUTPUT_UNPARSEABLE": FailureCode.TOOL_EXECUTION_ERROR.value,
    "INVALID_ARGUMENTS": FailureCode.TOOL_EXECUTION_ERROR.value,
    "NO_FINDING": FailureCode.UNKNOWN.value,
}

_RECOVERY_FAILURE_CODES: dict[str, str] = {
    "RECOVERABLE_TIMEOUT": FailureCode.TOOL_TIMEOUT.value,
    "RECOVERABLE_TOOL_MISSING": FailureCode.TOOL_NOT_FOUND.value,
    "RECOVERABLE_INVALID_ARGS": FailureCode.TOOL_EXECUTION_ERROR.value,
    "RECOVERABLE_EMPTY_OUTPUT": FailureCode.TOOL_EXECUTION_ERROR.value,
    "RECOVERABLE_SERVICE_UNAVAILABLE": FailureCode.TARGET_UNREACHABLE.value,
    "NON_RECOVERABLE_TARGET_DOWN": FailureCode.TARGET_UNREACHABLE.value,
    "RECOVERABLE_AUTH_REQUIRED": FailureCode.TARGET_AUTH_REQUIRED.value,
}

_GATEWAY_HINTS = (
    "bifrost",
    "llm",
    "model gateway",
    "model provider",
    "virtual key",
    "api key",
    "upstream model",
    "provider unavailable",
    "providers unavailable",
)
_PLANNER_HINTS = (
    "invalid llm response",
    "planner failure",
    "planner returned",
    "invalid assessmentdecision",
    "unparseable decision",
    "unparseable response",
)
_TOOL_HINTS = (
    "tool execution",
    "tool subprocess",
    "subprocess",
    "exit code",
    "adapter",
    "binary",
    "nmap",
    "nuclei",
    "ffuf",
    "zap",
    "http_probe",
    "http probe",
)
_POLICY_HINTS = (
    "policy",
    "out of scope",
    "prohibited category",
    "sec-01",
    "scope validation failed",
    "unauthorized host",
    "unauthorized port",
    "denied target",
)
_NETWORK_HINTS = (
    "connection refused",
    "connection reset",
    "connection error",
    "connecterror",
    "network unreachable",
    "no route to host",
    "host unreachable",
    "could not resolve",
    "name or service not known",
    "dns failure",
    "unreachable",
)
_TIMEOUT_HINTS = ("timed out", "timeout", "deadline exceeded")


def failure_code_for_diagnosis(classification: str | None) -> str | None:
    """Maps a deterministic DP-03 diagnosis onto a dashboard FailureCode."""
    if not classification:
        return None
    return _DIAGNOSIS_FAILURE_CODES.get(str(classification).strip().upper())


def _normalise_source(source: str | FailureSource | None) -> FailureSource:
    if isinstance(source, FailureSource):
        return source
    try:
        return FailureSource(str(source).strip().lower())
    except (ValueError, TypeError):
        return FailureSource.UNKNOWN


def classify_failure(
    error: Any,
    *,
    source: str | FailureSource | None = None,
    tool_name: str | None = None,
    status_code: int | None = None,
    classification: str | None = None,
) -> str:
    """Classifies a failure into a deterministic ``FailureCode`` string.

    ``source`` and ``tool_name`` are the structured signals that keep identical
    messages (for example "timed out") in their correct failure category.
    """
    mapped = failure_code_for_diagnosis(classification)
    if mapped:
        return mapped
    if error is None:
        return FailureCode.UNKNOWN.value

    # Typed exceptions outrank string heuristics.
    if isinstance(error, ToolTimeoutError):
        return FailureCode.TOOL_TIMEOUT.value

    err_str = str(error).strip()
    err_lower = err_str.lower()
    src = _normalise_source(source)
    if src is FailureSource.UNKNOWN and tool_name:
        src = FailureSource.TOOL
    status = status_code
    if status is None:
        status = getattr(error, "status_code", None) or getattr(error, "code", None)

    has_gateway_context = src is FailureSource.GATEWAY or any(h in err_lower for h in _GATEWAY_HINTS)
    has_planner_context = src is FailureSource.PLANNER or any(h in err_lower for h in _PLANNER_HINTS)
    has_tool_context = src is FailureSource.TOOL or any(h in err_lower for h in _TOOL_HINTS)
    has_policy_context = src is FailureSource.POLICY or any(h in err_lower for h in _POLICY_HINTS)

    # 1. Policy / scope rejection is unambiguous and must precede generic auth tests.
    if has_policy_context and any(
        h in err_lower
        for h in (
            "policy",
            "out of scope",
            "prohibited",
            "sec-01",
            "scope validation",
            "unauthorized host",
            "unauthorized port",
            "denied",
            "blocked",
        )
    ):
        return FailureCode.POLICY_DENIED.value

    # 2. Invalid planner output is a planner failure, never a gateway outage.
    if has_planner_context and any(
        h in err_lower for h in ("invalid", "unparseable", "validation", "json", "schema", "format", "empty")
    ):
        return FailureCode.PLANNER_FAILURE.value

    # 3. Quota / rate limiting (429, quota, daily token limit).
    if status == 429 or any(
        h in err_lower
        for h in (
            "quota",
            "daily token limit",
            "rate limit",
            "ratelimit",
            "resource_exhausted",
            "insufficient_quota",
            "tokens per minute",
            "requests per minute",
            "tpm limit",
            "rpm limit",
        )
    ):
        if has_gateway_context or not has_tool_context:
            return FailureCode.LLM_QUOTA_EXHAUSTED.value
        return FailureCode.TOOL_EXECUTION_ERROR.value

    # 4. Authentication: distinguish model credentials from target credentials.
    if status in (401, 403) or any(
        h in err_lower
        for h in (
            "invalid api key",
            "invalid_api_key",
            "auth_invalid",
            "authentication failed",
            "unauthorized",
            "forbidden",
            "permission_denied",
            "invalid authentication",
        )
    ):
        if has_gateway_context or any(
            h in err_lower for h in ("api key", "virtual key", "model permission", "provider permission")
        ):
            return FailureCode.LLM_AUTH_INVALID.value
        if src in (FailureSource.TOOL, FailureSource.TARGET):
            return FailureCode.TARGET_AUTH_REQUIRED.value
        return FailureCode.LLM_AUTH_INVALID.value

    # 5. Tool not found (exit 127 / missing binary). Never infer from a bare 127
    # such as an IP octet or response size.
    is_tool_127 = bool(
        "exit code 127" in err_lower
        or (re.search(r"\b127\b", err_lower) and "127." not in err_lower)
    )
    if (
        is_tool_127
        or any(
            h in err_lower
            for h in (
                "binary not found",
                "tool not found",
                "executable not found",
                "command not found",
                "not found in path",
                "filenotfounderror",
                "no such file or directory",
                "not installed",
            )
        )
    ) and not any(gw in err_lower for gw in ("bifrost", "gateway")):
        return FailureCode.TOOL_NOT_FOUND.value

    # 6. Target connectivity failure. Gateway-sourced transport errors stay in
    # the AI gateway category; tool/target-sourced ones describe the target.
    if any(h in err_lower for h in _NETWORK_HINTS):
        if has_gateway_context and not has_tool_context:
            return FailureCode.LLM_UNREACHABLE.value
        if src in (FailureSource.TOOL, FailureSource.TARGET) or has_tool_context:
            return FailureCode.TARGET_UNREACHABLE.value
        # A bare "connection refused" without a tool/gateway signal is a target
        # connectivity failure, not an LLM failure.
        return FailureCode.TARGET_UNREACHABLE.value

    # 7. Gateway transport failures (502/503/504, bad gateway, bare 504).
    if status in (502, 503, 504) or any(
        h in err_lower
        for h in (
            "gateway unavailable",
            "providers unavailable",
            "model gateway unavailable",
            "service unavailable",
            "bad gateway",
            "gateway timeout",
        )
    ):
        if has_tool_context and not has_gateway_context and status is None:
            return FailureCode.TOOL_EXECUTION_ERROR.value
        return FailureCode.LLM_UNREACHABLE.value

    # 8. Timeout: source decides whether this is a tool timeout or a gateway
    # timeout. Tool-style wording is enough even when no explicit source is set.
    if any(h in err_lower for h in _TIMEOUT_HINTS):
        if has_gateway_context and not has_tool_context:
            return FailureCode.LLM_UNREACHABLE.value
        if has_tool_context or src in (FailureSource.TOOL, FailureSource.TARGET):
            return FailureCode.TOOL_TIMEOUT.value
        # Ambiguous bare "timeout" is treated as a gateway transport timeout for
        # backwards compatibility. Explicit tool wording is handled above.
        return FailureCode.LLM_UNREACHABLE.value

    if has_tool_context and src is FailureSource.TOOL:
        return FailureCode.TOOL_EXECUTION_ERROR.value

    return FailureCode.UNKNOWN.value


def classify_failure_from_state(
    state: dict[str, Any] | None,
    error: Any | None = None,
    node: str | None = None,
) -> str:
    """Classifies a failure using the structured context already in run state.

    The deterministic failure diagnosis recorded by ``diagnose_failure_node``
    takes precedence over the free-text stop reason.  When a raw exception is
    passed (outer worker handler), the current graph node supplies the source.
    """
    state = state or {}
    diagnosis = state.get("failure_diagnosis")
    if isinstance(diagnosis, dict):
        mapped = failure_code_for_diagnosis(diagnosis.get("classification"))
        if mapped:
            return mapped

    recovery = state.get("recovery") or {}
    failure_type = str(recovery.get("last_failure_type") or "")
    if failure_type in _RECOVERY_FAILURE_CODES and error is None:
        return _RECOVERY_FAILURE_CODES[failure_type]

    node_lower = str(node or "").strip().lower()
    if node_lower in {"policy_gate", "validate_scope"}:
        src = FailureSource.POLICY
    elif node_lower in {"execute_tool", "recon", "preflight", "connectivity_setup", "verify_finding"}:
        src = FailureSource.TOOL
    elif node_lower in {"plan_action", "normalize_observations"}:
        src = FailureSource.PLANNER
    else:
        src = FailureSource.UNKNOWN

    message = error
    if message is None:
        message = state.get("stop_reason") or recovery.get("last_error") or state.get("error")
    tool_name = recovery.get("last_failed_tool")
    if not tool_name:
        action = state.get("current_action") or {}
        tool_name = action.get("tool_name") if isinstance(action, dict) else None

    return classify_failure(message, source=src, tool_name=tool_name)


def get_recommended_steps(code: str) -> list[str]:
    """Returns deterministic recommended steps derived solely from the failure code."""
    return _RECOMMENDED_STEPS.get(code, _RECOMMENDED_STEPS[FailureCode.UNKNOWN.value])
