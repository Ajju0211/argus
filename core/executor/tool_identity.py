"""Authoritative tool attribution for execution telemetry.

The planner's proposed action and the record produced by the execution layer
can diverge (for example, recon runs nmap while the current proposal is an
http_probe).  Event feed consumers must see the tool that *actually* produced
the output/error, with the proposed tool retained only for diagnosis.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any


@dataclass(frozen=True)
class ExecutionToolIdentity:
    """Resolved identity of an execution result for event emission."""

    tool: str
    proposed_tool: str | None
    action_id: str | None
    error_tool: str | None
    mismatch: bool
    reason: str | None


def _last_execution(state: dict[str, Any]) -> dict[str, Any]:
    records = state.get("executed_actions") or []
    for record in reversed(records):
        if isinstance(record, dict):
            return record
    return {}


def _tool_names(state: dict[str, Any]) -> set[str]:
    names = {"nmap", "nuclei", "ffuf", "zap", "http_probe"}
    for descriptor in state.get("available_tools") or []:
        if isinstance(descriptor, dict) and descriptor.get("tool_name"):
            names.add(str(descriptor["tool_name"]))
    return {name for name in names if name}


def _tool_in_error(error: str, tool_names: set[str]) -> str | None:
    """Returns a tool name explicitly quoted in an error message, if any."""
    lower = error.lower()
    for name in sorted(tool_names, key=len, reverse=True):
        if re.search(rf"(?<![\w-]){re.escape(name.lower())}(?![\w-])", lower):
            return name
    return None


def resolve_execution_tool_identity(state: dict[str, Any]) -> ExecutionToolIdentity:
    """Resolves which tool produced the latest execution record.

    Precedence: the last executed action is authoritative for output/errors;
    the current proposal is recorded separately as ``proposed_tool``.  A tool
    named inside the error text is used to detect a reporting mismatch.
    """
    executed = _last_execution(state)
    current = state.get("current_action") or {}
    recovery = state.get("recovery") or {}

    executed_tool = str(executed.get("tool_name") or executed.get("tool") or "").strip()
    proposed_tool = str(
        (current.get("tool_name") if isinstance(current, dict) else None)
        or recovery.get("last_failed_tool")
        or ""
    ).strip() or None

    error_text = " ".join(
        str(executed.get(key) or "")
        for key in ("error", "stderr", "stdout", "failure_type")
    )
    error_tool = _tool_in_error(error_text, _tool_names(state))
    tool = executed_tool or error_tool or proposed_tool or "tool"
    action_id = str(
        executed.get("action_id")
        or (current.get("action_id") if isinstance(current, dict) else None)
        or ""
    ).strip() or None

    mismatch = bool(
        (executed_tool and proposed_tool and executed_tool != proposed_tool)
        or (error_tool and executed_tool and error_tool != executed_tool)
        or (error_tool and proposed_tool and error_tool != proposed_tool)
    )
    reason: str | None = None
    if mismatch:
        if error_tool and executed_tool and error_tool != executed_tool:
            reason = f"Execution record names '{executed_tool}' but error names '{error_tool}'"
        elif executed_tool and proposed_tool:
            reason = f"Proposed '{proposed_tool}' but executed '{executed_tool}'"
        else:
            reason = "Error tool name does not match the current proposal"

    return ExecutionToolIdentity(
        tool=tool,
        proposed_tool=proposed_tool,
        action_id=action_id,
        error_tool=error_tool,
        mismatch=mismatch,
        reason=reason,
    )
