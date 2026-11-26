"""Execution-plan read-back derived from an authorized scope.

The plan is a deterministic, read-only projection of the scope that was just
read. It answers the operator's second question ("how is this going to run
against that server?") without touching the assessment processor, the policy
engine, or the tool adapters.
"""

from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field

from packages.contracts.scope import ScopeDocument


class ExecutionPlanStep(BaseModel):
    """One ordered phase of the planned assessment."""

    order: int
    phase: str
    title: str
    description: str
    action_categories: list[str] = Field(default_factory=list)
    targets: list[str] = Field(default_factory=list)
    ports: list[int] = Field(default_factory=list)


def _scope_values(scope: ScopeDocument | dict[str, Any]) -> tuple[list[str], list[int], list[str]]:
    """Extract (hosts, ports, action categories) from a scope document or mapping."""
    if isinstance(scope, ScopeDocument):
        hosts = list(scope.targets.allowed_hosts)
        ports = list(scope.ports.allowed_ports)
        categories = list(scope.actions.allowed_categories)
        return hosts, ports, categories

    targets = scope.get("targets") or {}
    if isinstance(targets, dict):
        hosts = [str(host) for host in (targets.get("allowed_hosts") or [])]
    else:
        hosts = [str(host) for host in (targets or [])]

    ports_block = scope.get("ports") or {}
    if isinstance(ports_block, dict):
        raw_ports = ports_block.get("allowed_ports") or []
    else:
        raw_ports = ports_block or []
    ports: list[int] = []
    for port in raw_ports:
        try:
            ports.append(int(port))
        except (TypeError, ValueError):
            continue

    actions = scope.get("actions") or {}
    if isinstance(actions, dict):
        categories = [str(item) for item in (actions.get("allowed_categories") or [])]
    else:
        categories = [str(item) for item in actions]

    return hosts, sorted(set(ports)), categories


def _objective_type(scope: ScopeDocument | dict[str, Any], objective: Any) -> str:
    """Resolve the objective type used to describe the final phase."""
    if isinstance(objective, str) and objective.strip():
        return objective.strip()
    if isinstance(objective, dict):
        objective_type = objective.get("type")
        if isinstance(objective_type, str) and objective_type.strip():
            return objective_type.strip()

    raw_objective = (
        scope.objective if isinstance(scope, ScopeDocument) else (scope.get("objective") or {})
    )
    if isinstance(raw_objective, dict):
        objective_type = raw_objective.get("type")
        if isinstance(objective_type, str) and objective_type.strip():
            return objective_type.strip()
    return "find_cve"


def build_execution_plan(
    scope: ScopeDocument | dict[str, Any],
    objective: Any = None,
) -> list[ExecutionPlanStep]:
    """Build the ordered plan of how the assessment will execute tasks.

    Only phases whose action category is permitted by the scope are included, so
    the plan can never advertise a capability the scope does not authorize.
    """
    hosts, ports, categories = _scope_values(scope)
    objective_type = _objective_type(scope, objective)
    target_label = ", ".join(hosts) if hosts else "the authorized host"
    port_label = ", ".join(str(port) for port in ports) if ports else "the authorized ports"
    scope_label = f"{target_label} on port{'s' if len(ports) != 1 else ''} {port_label}".strip()

    steps: list[ExecutionPlanStep] = []

    def _add(
        phase: str,
        title: str,
        description: str,
        step_categories: list[str] | None = None,
    ) -> None:
        steps.append(
            ExecutionPlanStep(
                order=len(steps) + 1,
                phase=phase,
                title=title,
                description=description,
                action_categories=step_categories or [],
                targets=hosts,
                ports=ports,
            )
        )

    _add(
        "validate_scope",
        "Validate and confirm scope",
        "Re-validate the confirmed scope document, its digest, and the explicit objective "
        "before any task is scheduled.",
    )
    _add(
        "preflight",
        "Pre-flight authorization",
        "Confirm the requested host and port sit inside the authorized scope and are not "
        "covered by a built-in refusal rule.",
    )
    _add(
        "environment_discovery",
        "Discover available capability",
        "Inventory the installed scanners and adapters that match the authorized action "
        "categories, and record which are unavailable.",
    )
    _add(
        "connectivity_setup",
        "Establish connectivity",
        f"Check reachability of {scope_label} and record how the environment connects "
        "before any probe is sent.",
    )

    if "network_recon" in categories:
        _add(
            "recon",
            "Network reconnaissance",
            f"Discover open ports and services on {scope_label}. Targets and ports are "
            "restricted to the authorized scope.",
            ["network_recon"],
        )
    if "web_crawl" in categories:
        _add(
            "content_discovery",
            "Content discovery",
            f"Crawl the authorized web endpoints on {scope_label} to map routes, parameters, "
            "and exposed content.",
            ["web_crawl"],
        )
    if "passive_vuln_scan" in categories:
        _add(
            "passive_scan",
            "Passive vulnerability scan",
            "Run non-intrusive checks that identify known issues without changing the "
            "target state.",
            ["passive_vuln_scan"],
        )
    if "active_template_check" in categories:
        _add(
            "active_templates",
            "Active template checks",
            f"Run targeted template checks against {scope_label}. Each check is gated by "
            "the policy engine against the confirmed scope.",
            ["active_template_check"],
        )

    _add(
        "verify_findings",
        "Verify findings and capture evidence",
        "Reproduce or reject each candidate finding and capture the evidence trail, "
        "including hashes, for every artifact produced.",
    )

    if objective_type == "autonomous_pentest":
        closing = (
            "Evaluate success against the autonomous objective, then report findings with "
            "the evidence trail."
        )
    elif objective_type == "exploit_chain":
        closing = (
            "Evaluate the exploit-chain objective and its required proof, then report the "
            "chain and the evidence trail."
        )
    else:
        closing = (
            "Evaluate the vulnerability-identification objective and report confirmed "
            "findings; no exploitation is attempted under this objective."
        )
    _add(
        "evaluate_completion",
        "Evaluate completion and report",
        closing,
    )

    return steps
