"""Deterministic Tool Selection Subsystem for ARGUS Planner (DP-01, D-12).

Implements multi-factor deterministic scoring to select the top candidate tools
matching the current assessment state, topology, objective, and scope boundaries.
"""

from dataclasses import dataclass, field
from typing import Any

from core.executor.tool_registry import ToolRegistry, get_default_registry
from integrations.tools.base import ToolAdapter
from packages.contracts.scope import ScopeDocument


@dataclass
class CandidateTool:
    """Represents a shortlisted tool candidate with its score and rationale."""

    tool: ToolAdapter
    score: int
    why_candidate: str
    score_components: dict[str, int] = field(default_factory=dict)

    @property
    def tool_name(self) -> str:
        return self.tool.tool_name

    @property
    def name(self) -> str:
        return self.tool.tool_name

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool.tool_name,
            "score": self.score,
            "why_candidate": self.why_candidate,
            "score_components": self.score_components,
            "manifest": self.tool.manifest.model_dump() if hasattr(self.tool, "manifest") and self.tool.manifest else None,
            "categories": self.tool.categories,
            "capabilities": self.tool.capabilities,
        }


class ToolSelector:
    """Selects and ranks candidate tools deterministically without LLM bias."""

    def __init__(self, registry: ToolRegistry | None = None) -> None:
        self.registry = registry or get_default_registry()

    def shortlist(
        self,
        state: dict[str, Any] | Any,
        limit: int = 5,
        registry: ToolRegistry | None = None,
        scope: ScopeDocument | dict[str, Any] | None = None,
    ) -> list[CandidateTool]:
        """Deterministically scores and selects top tools matching assessment context (DP-01).

        Args:
            state: AssessmentState dict or object containing topology, strategy, objective, scope, and history.
            limit: Maximum number of shortlisted candidates (default 5).
            registry: Optional custom ToolRegistry to use.
            scope: Optional explicit ScopeDocument or dict (falls back to state['scope']).

        Returns:
            List of CandidateTool sorted deterministically by score descending.
        """
        active_registry = registry or self.registry

        # Extract context fields safely from dict or object
        def _get(key: str, default: Any = None) -> Any:
            if isinstance(state, dict):
                return state.get(key, default)
            return getattr(state, key, default)

        strategy = str(_get("current_strategy", "") or "").upper()
        raw_objective = _get("assessment_objective", "")
        objective_str = (
            str(raw_objective) if not isinstance(raw_objective, dict) else " ".join(f"{k}:{v}" for k, v in raw_objective.items())
        ).lower()

        observations = _get("observations", []) or []
        discovered_services = _get("discovered_services", []) or []
        discovered_assets = _get("discovered_assets", []) or []
        effective_scope = scope if scope is not None else _get("scope", None)
        executed_actions = _get("executed_actions", []) or []
        recovery_state = _get("recovery", _get("recovery_state", None))

        # 1. Allowed categories enforcement (Hard Scope Filter)
        allowed_cats: set[str] | None = None
        if effective_scope is not None:
            if isinstance(effective_scope, ScopeDocument):
                allowed_cats = set(effective_scope.actions.allowed_categories)
            elif isinstance(effective_scope, dict):
                actions = effective_scope.get("actions", {})
                if isinstance(actions, dict) and "allowed_categories" in actions:
                    allowed_cats = set(actions["allowed_categories"])

        # 2. Extract recent tool failure counts without double-counting retry_map and executed_actions
        retry_failure_counts: dict[str, int] = {}
        if isinstance(recovery_state, dict):
            retry_map = recovery_state.get("retry_counts_by_action", {})
            for act_key, count in retry_map.items():
                if ":" in str(act_key):
                    tool_part = str(act_key).split(":")[0].strip().lower()
                    if tool_part:
                        retry_failure_counts[tool_part] = retry_failure_counts.get(tool_part, 0) + int(count)
        elif hasattr(recovery_state, "retry_counts_by_action"):
            for act_key, count in getattr(recovery_state, "retry_counts_by_action", {}).items():
                if ":" in str(act_key):
                    tool_part = str(act_key).split(":")[0].strip().lower()
                    if tool_part:
                        retry_failure_counts[tool_part] = retry_failure_counts.get(tool_part, 0) + int(count)

        exec_failure_counts: dict[str, int] = {}
        for action_record in executed_actions:
            if isinstance(action_record, dict) and (action_record.get("failed") or action_record.get("error")):
                tname = str(action_record.get("tool_name", "")).strip().lower()
                if tname:
                    exec_failure_counts[tname] = exec_failure_counts.get(tname, 0) + 1

        failure_counts: dict[str, int] = {}
        for tname in set(retry_failure_counts) | set(exec_failure_counts):
            failure_counts[tname] = max(
                retry_failure_counts.get(tname, 0),
                exec_failure_counts.get(tname, 0),
            )

        # The most recent failure identifier is authoritative even if the failed
        # action record has not propagated into ``executed_actions`` yet.
        if isinstance(recovery_state, dict):
            last_failed_tool = str(recovery_state.get("last_failed_tool") or "").strip().lower()
            if last_failed_tool and failure_counts.get(last_failed_tool, 0) == 0:
                failure_counts[last_failed_tool] = 1

        # 3. Analyze Topology & Observations
        has_web = False
        has_open_ports = len(discovered_services) > 0

        for svc in discovered_services:
            if isinstance(svc, dict):
                port = svc.get("port")
                sname = str(svc.get("service", "")).lower()
                if port in (80, 443, 8080, 8443) or "http" in sname or "web" in sname:
                    has_web = True
            elif hasattr(svc, "port"):
                port = getattr(svc, "port")
                sname = str(getattr(svc, "service", "")).lower()
                if port in (80, 443, 8080, 8443) or "http" in sname or "web" in sname:
                    has_web = True

        for obs in observations:
            port = obs.get("port") if isinstance(obs, dict) else getattr(obs, "port", None)
            if port in (80, 443, 8080, 8443):
                has_web = True
            otype = str(obs.get("observation_type", "") if isinstance(obs, dict) else getattr(obs, "observation_type", "")).lower()
            if "http" in otype or "web" in otype or "url" in otype:
                has_web = True

        candidates: list[tuple[int, int, str, CandidateTool]] = []
        cost_penalty = {"LOW": 0, "MEDIUM": -2, "HIGH": -5}
        risk_penalty = {"LOW": 0, "MEDIUM": -2, "HIGH": -5}

        for tool in active_registry.list_tools():
            tool_name = tool.tool_name.lower()
            tool_cats = set(tool.categories)

            # Hard Gate: Out-of-scope categories are strictly excluded
            if allowed_cats is not None:
                if not (tool_cats & allowed_cats) and "verification_replay" not in tool_cats:
                    continue

            # Hard Gate: Check availability
            is_avail, avail_reason = tool.check_availability()
            if not is_avail:
                continue

            score = 0
            score_components: dict[str, int] = {}
            reasons: list[str] = []

            # Factor A: Strategy Alignment
            if strategy in ("INITIAL_RECON", "RECON"):
                if "network_recon" in tool_cats:
                    score += 30
                    score_components["strategy_recon"] = 30
                    reasons.append("primary network discovery")
                elif "service_fingerprint" in tool_cats:
                    score += 15
                    score_components["strategy_fingerprint"] = 15
                    reasons.append("service discovery")
                elif "content_discovery" in tool_cats or "web_crawl" in tool_cats:
                    score += 10
                    score_components["strategy_crawl"] = 10
                    reasons.append("surface crawling")

            elif strategy in ("SERVICE_ENUMERATION", "ENUMERATION"):
                if any(c in tool_cats for c in ("service_fingerprint", "content_discovery", "web_crawl")):
                    score += 30
                    score_components["strategy_enumeration"] = 30
                    reasons.append("deep service enumeration")
                elif "network_recon" in tool_cats:
                    score += 10
                    score_components["strategy_recon"] = 10

            elif strategy in ("CVE_VERIFICATION", "VERIFICATION", "EXPLOITATION"):
                if "active_template_check" in tool_cats:
                    score += 40
                    score_components["strategy_active_verification"] = 40
                    reasons.append("targeted vulnerability verification")
                elif "passive_vuln_scan" in tool_cats or "verification_replay" in tool_cats:
                    score += 25
                    score_components["strategy_passive_verification"] = 25
                    reasons.append("passive vulnerability detection")

            # Factor B: Topology & Observation Alignment
            if has_web and any(c in tool_cats for c in ("web_crawl", "content_discovery", "active_template_check", "service_fingerprint")):
                web_bonus = 20
                score += web_bonus
                score_components["web_topology_match"] = web_bonus
                reasons.append("matches active HTTP/web service")
            elif not has_open_ports and "network_recon" in tool_cats:
                recon_bonus = 25
                score += recon_bonus
                score_components["no_open_ports_recon"] = recon_bonus
                reasons.append("initial port scan needed")

            # Factor C: Objective Alignment
            if any(term in objective_str for term in ("cve", "vuln", "exploit", "path traversal", "sqli", "rce")):
                if "active_template_check" in tool_cats or "passive_vuln_scan" in tool_cats:
                    score += 20
                    score_components["objective_cve_match"] = 20
                    reasons.append("objective targets vulnerability proof")
            if any(term in objective_str for term in ("service", "port", "recon", "discover")):
                if "network_recon" in tool_cats or "service_fingerprint" in tool_cats:
                    score += 15
                    score_components["objective_recon_match"] = 15
                    reasons.append("objective targets service discovery")

            # Factor D: Failure Penalty (Deprioritize repeatedly failed tools)
            fails = failure_counts.get(tool_name, 0)
            if fails > 0:
                fail_penalty = -25 * fails
                score += fail_penalty
                score_components["failure_penalty"] = fail_penalty
                reasons.append(f"penalized for {fails} prior failure(s)")

            # Factor E: Cost and Risk Penalty
            manifest = getattr(tool, "manifest", None)
            c_cost = manifest.cost if manifest else "LOW"
            r_risk = manifest.risk_level if manifest else "LOW"
            c_pen = cost_penalty.get(c_cost, 0)
            r_pen = risk_penalty.get(r_risk, 0)
            overhead_pen = c_pen + r_pen
            if overhead_pen != 0:
                score += overhead_pen
                score_components["overhead_penalty"] = overhead_pen

            why_candidate = "; ".join(reasons) if reasons else "registered security adapter"

            candidate = CandidateTool(
                tool=tool,
                score=score,
                why_candidate=why_candidate,
                score_components=score_components,
            )

            # Deterministic tuple sort key:
            # (-score, overhead_pen, tool_name)
            candidates.append((-score, overhead_pen, tool_name, candidate))

        # Sort deterministically
        candidates.sort(key=lambda x: (x[0], x[1], x[2]))

        return [item[3] for item in candidates[:limit]]

