"""Bounded Adaptive Recovery Engine for ARGUS.

Implements failure taxonomy classification, exponential backoff with jitter,
loop detection, and graceful recovery branching.

The taxonomy distinguishes failures that *can* be recovered by retrying with
corrected arguments or by falling back to another capable tool from failures
that genuinely cannot make progress (target down, scope expired, cancellation).
Only the latter group short-circuits recovery; the recoverable group is bounded
by ``max_consecutive_failures`` and per-action retry counters.
"""

import random
from typing import Any

from engine.state import RecoveryState


class FailureType:
    RECOVERABLE_TIMEOUT = "RECOVERABLE_TIMEOUT"
    RECOVERABLE_EMPTY_OUTPUT = "RECOVERABLE_EMPTY_OUTPUT"
    RECOVERABLE_RATE_LIMIT = "RECOVERABLE_RATE_LIMIT"
    # The tool rejected the proposal (schema/argument validation). The action can
    # be repaired or replaced by a different tool; it is not a terminal failure.
    RECOVERABLE_INVALID_ARGS = "RECOVERABLE_INVALID_ARGS"
    RECOVERABLE_TOOL_MISSING = "RECOVERABLE_TOOL_MISSING"
    RECOVERABLE_SERVICE_UNAVAILABLE = "RECOVERABLE_SERVICE_UNAVAILABLE"
    RECOVERABLE_AUTH_REQUIRED = "RECOVERABLE_AUTH_REQUIRED"
    RECOVERABLE_DEPENDENCY = "RECOVERABLE_DEPENDENCY"
    NON_RECOVERABLE_TARGET_DOWN = "NON_RECOVERABLE_TARGET_DOWN"
    # Retained for backwards compatibility with persisted state / external
    # consumers. New classifications prefer the recoverable variants above.
    NON_RECOVERABLE_DEPENDENCY = "NON_RECOVERABLE_DEPENDENCY"
    NON_RECOVERABLE_BUDGET_EXCEEDED = "NON_RECOVERABLE_BUDGET_EXCEEDED"
    HUMAN_INTERVENTION_SCOPE_EXPIRED = "HUMAN_INTERVENTION_SCOPE_EXPIRED"
    HUMAN_INTERVENTION_CANCELLED = "HUMAN_INTERVENTION_CANCELLED"


NON_RECOVERABLE_FAILURE_TYPES = frozenset(
    {
        FailureType.NON_RECOVERABLE_TARGET_DOWN,
        FailureType.NON_RECOVERABLE_DEPENDENCY,
        FailureType.NON_RECOVERABLE_BUDGET_EXCEEDED,
        FailureType.HUMAN_INTERVENTION_SCOPE_EXPIRED,
        FailureType.HUMAN_INTERVENTION_CANCELLED,
    }
)

TRANSIENT_FAILURE_TYPES = frozenset(
    {
        FailureType.RECOVERABLE_TIMEOUT,
        FailureType.RECOVERABLE_RATE_LIMIT,
        FailureType.RECOVERABLE_SERVICE_UNAVAILABLE,
    }
)

# Deterministic diagnosis classification -> recovery taxonomy.
_DIAGNOSIS_TO_FAILURE_TYPE = {
    "TOOL_MISSING": FailureType.RECOVERABLE_TOOL_MISSING,
    "SERVICE_UNAVAILABLE": FailureType.RECOVERABLE_SERVICE_UNAVAILABLE,
    "TARGET_UNREACHABLE": FailureType.NON_RECOVERABLE_TARGET_DOWN,
    "AUTH_REQUIRED": FailureType.RECOVERABLE_AUTH_REQUIRED,
    "RATE_LIMITED": FailureType.RECOVERABLE_RATE_LIMIT,
    "TIMEOUT": FailureType.RECOVERABLE_TIMEOUT,
    "OUTPUT_UNPARSEABLE": FailureType.RECOVERABLE_EMPTY_OUTPUT,
    "INVALID_ARGUMENTS": FailureType.RECOVERABLE_INVALID_ARGS,
    "SCOPE_BLOCKED": FailureType.HUMAN_INTERVENTION_SCOPE_EXPIRED,
    "NO_FINDING": FailureType.RECOVERABLE_EMPTY_OUTPUT,
    "UNKNOWN": FailureType.RECOVERABLE_DEPENDENCY,
}


def failure_type_for_diagnosis(classification: str | None, default: str | None = None) -> str:
    """Maps a deterministic diagnosis classification onto the recovery taxonomy."""
    if classification:
        mapped = _DIAGNOSIS_TO_FAILURE_TYPE.get(str(classification).upper())
        if mapped:
            return mapped
    return default or FailureType.RECOVERABLE_DEPENDENCY


def classify_error(error_code: int | str, message: str) -> str:
    """Classifies an error string or status code into the failure taxonomy."""
    msg = f"{error_code} {message}".lower()

    if "429" in msg or "rate limit" in msg or "too many requests" in msg:
        return FailureType.RECOVERABLE_RATE_LIMIT
    if "timeout" in msg or "timed out" in msg or "deadline exceeded" in msg or str(error_code) == "124":
        return FailureType.RECOVERABLE_TIMEOUT
    if "empty output" in msg or "no output" in msg or "no data" in msg:
        return FailureType.RECOVERABLE_EMPTY_OUTPUT
    if "expired" in msg:
        return FailureType.HUMAN_INTERVENTION_SCOPE_EXPIRED
    if "cancelled" in msg or "canceled" in msg:
        return FailureType.HUMAN_INTERVENTION_CANCELLED

    # Argument/schema rejection: the tool never ran, so retrying with repaired
    # arguments (or a different tool) is meaningful.
    if (
        "invalid or dangerous arguments" in msg
        or "invalid arguments" in msg
        or "invalid argument" in msg
        or "validationerror" in msg
        or "validation error" in msg
        or "field required" in msg
        or "must use http" in msg
        or "dangerous characters" in msg
        or "not in pinned registry" in msg
    ):
        return FailureType.RECOVERABLE_INVALID_ARGS

    if (
        str(error_code) == "127"
        or "command not found" in msg
        or "executable file not found" in msg
        or "not installed" in msg
        or "no such file or directory" in msg
    ):
        return FailureType.RECOVERABLE_TOOL_MISSING

    if (
        "401" in msg
        or "403" in msg
        or "unauthorized" in msg
        or "forbidden" in msg
        or "auth required" in msg
        or "credentials required" in msg
    ):
        return FailureType.RECOVERABLE_AUTH_REQUIRED

    if "connection refused" in msg:
        return FailureType.RECOVERABLE_SERVICE_UNAVAILABLE

    # The target itself is unreachable: no retry or alternate tool can help.
    if (
        "host unreachable" in msg
        or "no route to host" in msg
        or "could not resolve" in msg
        or "name or service not known" in msg
        or "dns failure" in msg
    ):
        return FailureType.NON_RECOVERABLE_TARGET_DOWN

    if (
        "503" in msg
        or "service unavailable" in msg
        or "temporarily unavailable" in msg
        or "connection reset" in msg
        or "daemon" in msg
        or "docker" in msg
    ):
        return FailureType.RECOVERABLE_SERVICE_UNAVAILABLE

    if "dependency" in msg or "unavailable" in msg:
        return FailureType.RECOVERABLE_DEPENDENCY

    # Unknown failures are treated as recoverable within the bounded retry
    # budget. A single unrecognised error must not end the assessment.
    return FailureType.RECOVERABLE_DEPENDENCY


def compute_exponential_backoff(
    attempt: int, base: float = 1.0, max_seconds: float = 30.0
) -> float:
    """Computes exponential backoff with uniform random jitter."""
    backoff = min(max_seconds, base * (2 ** max(0, attempt - 1)))
    jitter = random.uniform(0.1, 1.0)
    return float(round(backoff + jitter, 2))


def apply_adaptive_recovery(
    current_recovery: dict[str, Any], failure_type: str, action_fingerprint: str | None = None
) -> tuple[dict[str, Any], bool]:
    """Updates recovery state and evaluates whether the agent can continue.

    This is the single place where ``consecutive_failures`` is incremented.
    Callers must not increment it themselves.
    """
    rec = RecoveryState.model_validate(current_recovery)
    new_consecutive = rec.consecutive_failures + 1

    retry_counts = dict(rec.retry_counts_by_action)
    if action_fingerprint:
        retry_counts[action_fingerprint] = retry_counts.get(action_fingerprint, 0) + 1

    # Check bounds
    can_continue = True
    active_backoff = 0.0

    if (
        failure_type in NON_RECOVERABLE_FAILURE_TYPES
        or new_consecutive > rec.max_consecutive_failures
        or (action_fingerprint and retry_counts[action_fingerprint] > 2)
    ):
        can_continue = False
    elif failure_type == FailureType.RECOVERABLE_RATE_LIMIT:
        active_backoff = compute_exponential_backoff(new_consecutive)
    elif failure_type == FailureType.RECOVERABLE_SERVICE_UNAVAILABLE:
        active_backoff = compute_exponential_backoff(new_consecutive, base=0.5, max_seconds=10.0)
    elif failure_type == FailureType.RECOVERABLE_TIMEOUT:
        active_backoff = compute_exponential_backoff(new_consecutive, base=1.0, max_seconds=10.0)

    updated_state = {
        **rec.model_dump(),
        "consecutive_failures": new_consecutive,
        "active_backoff_seconds": active_backoff,
        "last_failure_type": failure_type,
        "retry_counts_by_action": retry_counts,
    }
    return updated_state, can_continue