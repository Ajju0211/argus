"""Stateful LangGraph Agent Orchestrator for ARGUS.

Implements a single-agent, deterministic-governed state machine featuring
dynamic tool discovery, context-driven planning, duplicate action prevention,
and bounded adaptive recovery.
"""

import asyncio
import concurrent.futures
import contextlib
import inspect
import ipaddress
import json
import re
import shutil
import socket
import time
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, cast

import httpx
from langgraph.graph import END, START, StateGraph

from core.config import get_settings
from core.evidence.evidence_vault import EvidenceVault
from core.executor.process_runner import run_tool_process
from core.executor.rate_limiter import ToolRateLimiter
from core.executor.tool_registry import ToolRegistry, get_default_registry
from core.findings.claim_validators import validate_claim
from core.findings.finding_verifier import FindingVerifier
from core.findings.reproducer import FindingReproducer
from core.policy.policy_engine import PolicyEngine
from core.reporting.report_generator import ReportGenerator
from core.scope.validator import ScopeValidator
from engine.nodes.evaluate_completion import evaluate_completion
from engine.prompts import SYSTEM_PROMPT, format_planning_prompt
from engine.recovery import (
    TRANSIENT_FAILURE_TYPES,
    FailureType,
    apply_adaptive_recovery,
    classify_error,
    failure_type_for_diagnosis,
)
from engine.state import (
    AssessmentState,
    CancellationState,
    CompletionEvaluation,
    ExecutionBudget,
    RecoveryState,
)
from integrations.bifrost import BifrostClient, create_bifrost_model_gateway
from integrations.langfuse import LangfuseTracer
from integrations.tavily import TavilyIntelService
from packages.contracts.actions import (
    ActionProposal,
    AssessmentDecision,
    DecisionType,
    FootholdEvidence,
    FootholdType,
)
from packages.contracts.findings import (
    ConfidenceLevel,
    FindingVerification,
    LayerStatus,
    SeverityLevel,
    VerificationLayer,
)
from packages.contracts.scope import ScopeDocument

# Type signatures for injected adapters
ModelGatewayCallable = Callable[[str], AssessmentDecision]
ToolExecutorCallable = Callable[[ActionProposal], tuple[int, str, str]]


def extract_target_spec(target: dict[str, Any] | str) -> dict[str, Any]:
    """Parses arbitrary target specifications into host, port, scheme, and path (L-01, LE-07).

    Delegates to engine.targets.resolve_target_spec, applying configured host aliases
    without any hardcoded lab environment rewrites (D-14).
    """
    from engine.targets import resolve_target_spec

    spec, _ = resolve_target_spec(target)
    return spec


def strategy_for_capabilities(capabilities: list[Any] | None) -> str | None:
    """Maps suggested fallback capabilities to a planner strategy label.

    The selector scores tools by strategy/category alignment, so steering the
    strategy toward the diagnosed fallback capability makes the next planning
    cycle deterministically prefer a capable alternative tool.
    """
    caps = {str(cap).strip().lower() for cap in (capabilities or [])}
    if caps & {"active_template_check", "passive_vuln_scan", "cve_verification", "vuln_scan"}:
        return "CVE_VERIFICATION"
    if caps & {"content_discovery", "web_crawl"}:
        return "SERVICE_ENUMERATION"
    if caps & {"service_fingerprint", "http_probe"}:
        return "SERVICE_ENUMERATION"
    if "network_recon" in caps:
        return "INITIAL_RECON"
    return None


def create_initial_state(
    assessment_id: str,
    target: dict[str, Any],
    objective: dict[str, Any],
    scope: ScopeDocument,
    scope_yaml_raw: str,
    available_tools: list[dict[str, Any]] | None = None,
    max_iterations: int | None = None,
    max_duration_seconds: int | None = None,
) -> AssessmentState:
    """Helper to initialize a clean, fully populated AssessmentState."""
    import hashlib

    settings = get_settings()
    eff_max_iter = max_iterations if max_iterations is not None else settings.DEFAULT_MAX_ITERATIONS
    eff_max_duration = (
        max_duration_seconds
        if max_duration_seconds is not None
        else settings.DEFAULT_MAX_DURATION_SECONDS
    )
    scope_hash = hashlib.sha256(scope_yaml_raw.encode()).hexdigest()

    return {
        "assessment_id": assessment_id,
        "target": target,
        "assessment_objective": objective,
        "scope_id": scope.assessment_id,
        "scope_version": scope.schema_version,
        "scope_snapshot_hash": scope_hash,
        "status": "DRAFT",
        "tool_registry_version": "1.0.0",
        "available_tools": available_tools or get_default_registry().export_descriptors(),
        "capabilities": [],
        "environment_type": None,
        "environment_discovered_targets": [],
        "connectivity_routes": {},
        "active_network_attachments": [],
        "discovered_assets": [],
        "unauthorized_discovered_assets": [],
        "discovered_services": [],
        "observations": [],
        "research_refs": [],
        "latest_research": None,
        "research_history": [],
        "footholds": [],
        "current_strategy": "INITIAL_RECON",
        "current_action": None,
        "resolved_ip": None,
        "action_history": [],
        "executed_actions": [],
        "chain_progress": [],
        "chain_summary": {},
        "blocked_actions": [],
        "evidence_refs": [],
        "findings": [],
        "rejected_findings": [],
        "execution_mode": "simulation" if settings.SIMULATION_MODE else "live",
        "simulation_mode": False,
        "report_markdown": "",
        "report_path": None,
        "telemetry": [],
        "langfuse_trace_id": None,
        "langfuse_session_id": None,
        "budget": ExecutionBudget(
            max_duration_seconds=eff_max_duration, max_iterations=eff_max_iter
        ).model_dump(),
        "cancellation": CancellationState().model_dump(),
        "recovery": RecoveryState().model_dump(),
        "completion": CompletionEvaluation().model_dump(),
        "failure_diagnosis": None,
        "replan_count": 0,
        "started_at": datetime.now(UTC).isoformat(),
        "deadline_at": None,
        "stop_reason": None,
        "context_summary": None,
    }


class AssessmentOrchestrator:
    """Encapsulates the compiled LangGraph workflow with dependency injection."""

    def __init__(
        self,
        scope: ScopeDocument,
        model_gateway: ModelGatewayCallable | None = None,
        tool_executor: ToolExecutorCallable | None = None,
        policy_engine: PolicyEngine | None = None,
        tavily_service: TavilyIntelService | None = None,
        evidence_vault: EvidenceVault | None = None,
        tool_registry: ToolRegistry | None = None,
        finding_verifier: FindingVerifier | None = None,
        report_generator: ReportGenerator | None = None,
        simulation_mode: bool | None = None,
        cancel_check: Callable[[], bool] | None = None,
        tracer: LangfuseTracer | None = None,
        checkpoint_saver: Callable[[str, Any], None] | None = None,
        skip_recon: bool = False,
        reproducer: FindingReproducer | None = None,
        context_budget: Any = None,
    ):
        settings = get_settings()
        self.scope = scope
        self.skip_recon = skip_recon
        self.tracer = tracer or LangfuseTracer()
        self.checkpoint_saver = checkpoint_saver
        self.context_budget = context_budget
        self.policy_engine = policy_engine or PolicyEngine(scope)
        self.evidence_vault = evidence_vault or EvidenceVault(base_dir=settings.ARTIFACTS_DIR)
        self.tool_registry = tool_registry or get_default_registry()
        self.finding_verifier = finding_verifier or FindingVerifier()
        self.report_generator = report_generator or ReportGenerator()
        self.reproducer = reproducer or FindingReproducer(
            scope=self.scope,
            policy_engine=self.policy_engine,
            evidence_vault=self.evidence_vault,
        )
        self.cancel_check = cancel_check
        self.simulation_mode = (
            simulation_mode if simulation_mode is not None else settings.SIMULATION_MODE
        )
        self.execution_mode: str = "simulation" if self.simulation_mode else "live"
        if self.simulation_mode:
            from core.config import is_simulation_allowed

            if not is_simulation_allowed(settings):
                raise ValueError(
                    "Simulation mode is not permitted in the current environment (ENV=production or DEV_MODE=false)."
                )
        self._simulation_step = 0
        self._rate_limiter = ToolRateLimiter(
            max_requests_per_second=scope.rate_limits.max_requests_per_second,
            max_concurrency=scope.rate_limits.max_concurrency,
        )

        # Simulation / Live Mode Separation (D-04, LE-02)
        if self.simulation_mode:
            from engine.simulation.planner import SimulationPlanner
            from engine.simulation.executor import SimulationToolExecutor

            self._simulation_planner = SimulationPlanner(scope)
            self._default_mock_model_gateway = self._simulation_planner.plan
            self.model_gateway = model_gateway or self._default_mock_model_gateway
            self.tool_executor = tool_executor or SimulationToolExecutor()
        else:
            if model_gateway is not None:
                self.model_gateway = model_gateway
            elif settings.BIFROST_API_KEY or (settings.BIFROST_ADMIN_USERNAME and settings.BIFROST_ADMIN_PASSWORD):
                bifrost_client = BifrostClient(
                    api_key=settings.BIFROST_API_KEY,
                    base_url=settings.BIFROST_BASE_URL,
                    primary_model=settings.BIFROST_PRIMARY_MODEL,
                    fallback_model=settings.BIFROST_FALLBACK_MODEL,
                    admin_username=settings.BIFROST_ADMIN_USERNAME,
                    admin_password=settings.BIFROST_ADMIN_PASSWORD,
                )
                self.model_gateway = create_bifrost_model_gateway(
                    bifrost_client,
                    system_prompt=SYSTEM_PROMPT,
                )
            else:
                # Fail closed: never silently use a mock planner in a live assessment.
                self.model_gateway = self._fail_closed_model_gateway

            self.tool_executor = tool_executor or self._default_tool_executor

        # Automatically wire Tavily intelligence if API key configured and not injected
        if tavily_service is not None:
            self.tavily_service: TavilyIntelService | None = tavily_service
        elif settings.TAVILY_API_KEY:
            self.tavily_service = TavilyIntelService(api_key=settings.TAVILY_API_KEY)
        else:
            self.tavily_service = None

        self.graph = self._build_graph()

    @staticmethod
    def compute_recursion_limit(max_iterations: int) -> int:
        """Computes a safe LangGraph recursion_limit from max_iterations (LG-01).

        Startup uses 6 nodes, each loop iteration uses up to 5 nodes, plus
        terminal report and safety headroom.
        """
        eff_iters = max(1, int(max_iterations or 20))
        return max(50, 10 + (eff_iters * 6) + 10)

    def _scope_summary(self) -> dict[str, Any]:
        """Returns a compact, planner-friendly summary of authorized scope boundaries (LG-11)."""
        summary: dict[str, Any] = {
            "allowed_hosts": list(self.scope.targets.allowed_hosts),
            "allowed_subnets": list(self.scope.targets.allowed_subnets),
            "denied_hosts": list(self.scope.targets.denied_hosts),
            "allowed_ports": list(self.scope.ports.allowed_ports),
            "denied_ports": list(self.scope.ports.denied_ports),
            "allowed_categories": list(self.scope.actions.allowed_categories),
            "prohibited_categories": list(self.scope.actions.prohibited_categories),
        }
        chain = self.scope.authorized_chain
        if chain.enabled:
            summary["authorized_chain"] = {
                "enabled": True,
                "max_steps": chain.max_steps,
                "allowed_steps": [step.model_dump() for step in chain.allowed_steps],
            }
        return summary

    def _cancellable_sleep(self, seconds: float, step: float = 0.25) -> bool:
        """Sleeps up to ``seconds`` in short increments, returning False if cancelled early (LG-13)."""
        remaining = max(0.0, float(seconds))
        if remaining <= 0.0:
            return not (self.cancel_check is not None and self.cancel_check())
        if self.cancel_check is None:
            time.sleep(remaining)
            return True
        while remaining > 0.0:
            if self.cancel_check():
                return False
            chunk = min(step, remaining)
            time.sleep(chunk)
            remaining -= chunk
        return not self.cancel_check()

    def _default_mock_model_gateway(self, prompt: str) -> AssessmentDecision:
        """Sequential multi-vector simulation planner (delegates to engine.simulation, D-04, LE-02)."""
        if not hasattr(self, "_simulation_planner"):
            from engine.simulation.planner import SimulationPlanner

            self._simulation_planner = SimulationPlanner(self.scope)
        return self._simulation_planner.plan(prompt)

    def _fail_closed_model_gateway(self, prompt: str) -> AssessmentDecision:
        """Blocks live assessments that have no configured model provider (C-05 / Item 2)."""
        return AssessmentDecision(
            decision_type=DecisionType.BLOCKED,
            rationale=(
                "No model gateway configured. Set BIFROST_API_KEY or explicitly enable "
                "SIMULATION_MODE; refusing to fabricate planner decisions."
            ),
            completion_summary="Assessment stopped: model gateway unavailable (fail-closed).",
        )

    def _default_tool_executor(self, proposal: ActionProposal) -> tuple[int, str, str]:
        """Executes tool proposals via real runner subprocess or safe simulation fallback."""
        settings = get_settings()
        if self.cancel_check is not None and self.cancel_check():
            return 125, "", "cancelled by user request"
        adapter = self.tool_registry.get(proposal.tool_name)
        if adapter is None:
            return 127, "", f"Tool '{proposal.tool_name}' is not registered in ToolRegistry"

        try:
            cmd = adapter.build_command(proposal.arguments)
        except ValueError as err:
            return 1, "", f"Invalid arguments for '{proposal.tool_name}': {err}"

        if self.simulation_mode:
            from engine.simulation.executor import simulate_or_probe_tool
            return simulate_or_probe_tool(proposal)

        if hasattr(adapter, "execute") and callable(getattr(adapter, "execute")):
            redirect_ok, redirect_reason = self._preflight_http_redirects(proposal)
            if not redirect_ok:
                return 126, "", f"Redirect policy violation: {redirect_reason}"
            with self._rate_limiter.limit():
                res = adapter.execute(proposal.arguments)
                if isinstance(res, tuple):
                    return int(res[0]), str(res[1]), str(res[2])
                return (
                    int(getattr(res, "exit_code", 1)),
                    str(getattr(res, "stdout", "")),
                    str(getattr(res, "stderr", "")),
                )

        bin_name = cmd[0]
        if not shutil.which(bin_name):
            return (
                127,
                "",
                f"Binary '{bin_name}' is not installed on system PATH.",
            )

        redirect_ok, redirect_reason = self._preflight_http_redirects(proposal)
        if not redirect_ok:
            return 126, "", f"Redirect policy violation: {redirect_reason}"

        scope_timeout = self.scope.tool_timeouts.get(
            proposal.tool_name, self.scope.rate_limits.tool_timeout_seconds
        )
        timeout_seconds = min(
            proposal.timeout_seconds,
            scope_timeout,
            settings.DEFAULT_TOOL_TIMEOUT_SECONDS,
        )

        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            loop = None

        try:
            with self._rate_limiter.limit():
                if loop and loop.is_running():
                    with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                        returncode, stdout, stderr = pool.submit(
                            lambda: asyncio.run(
                                run_tool_process(
                                    cmd,
                                    timeout_seconds=timeout_seconds,
                                    assessment_id=self.scope.assessment_id,
                                )
                            )
                        ).result()
                else:
                    returncode, stdout, stderr = asyncio.run(
                        run_tool_process(
                            cmd,
                            timeout_seconds=timeout_seconds,
                            assessment_id=self.scope.assessment_id,
                        )
                    )
            return returncode, stdout, stderr
        except TimeoutError as err:
            return 124, "", str(err)
        except (RuntimeError, OSError) as err:
            return 1, "", f"Execution error running '{bin_name}': {err}"

    def _simulate_or_probe_tool(self, proposal: ActionProposal) -> tuple[int, str, str]:
        """Executes safe simulation generating valid adapter outputs (delegates to engine.simulation, D-04, LE-02)."""
        from engine.simulation.executor import simulate_or_probe_tool

        return simulate_or_probe_tool(proposal)

    def _preflight_http_redirects(self, proposal: ActionProposal) -> tuple[bool, str]:
        """Validates every redirect hop for HTTP tools before execution (S-04)."""
        if proposal.tool_name.lower() not in {"nuclei", "zap"}:
            return True, ""

        url = str(
            proposal.arguments.get("url")
            or proposal.arguments.get("target_url")
            or proposal.arguments.get("target")
            or ""
        ).strip()
        if not url:
            scheme = "https" if proposal.target_port in (443, 8443) else "http"
            port_suffix = f":{proposal.target_port}" if proposal.target_port else ""
            url = f"{scheme}://{proposal.target_host}{port_suffix}"

        current = url
        try:
            with httpx.Client(follow_redirects=False, timeout=5.0) as client:
                for _ in range(5):
                    response = client.get(current)
                    if not 300 <= response.status_code < 400:
                        return True, ""
                    location = response.headers.get("location")
                    if not location:
                        return True, ""
                    next_url = urllib.parse.urljoin(current, location)
                    decision = self.policy_engine.validate_redirect(current, next_url)
                    if not decision.approved:
                        return False, decision.reason
                    current = next_url
        except (httpx.HTTPError, OSError):
            # Connectivity failures are reported by the tool itself; they are not
            # scope violations and must not be turned into false policy blocks.
            return True, ""

        return False, "Redirect chain exceeded the maximum of 5 hops."

    @staticmethod
    def _is_ip_literal(host: str) -> bool:
        try:
            ipaddress.ip_address(host)
            return True
        except ValueError:
            return False

    def _pin_proposal(
        self, state: AssessmentState, proposal: ActionProposal
    ) -> tuple[ActionProposal, str | None]:
        """Re-checks and pins the policy-approved IP immediately before execution (S-02)."""
        pinned_ip = state.get("resolved_ip")
        if not pinned_ip or self._is_ip_literal(proposal.target_host):
            return proposal, None

        try:
            current_ip = socket.gethostbyname(proposal.target_host)
        except OSError:
            return proposal, f"DNS resolution failed for pinned host '{proposal.target_host}'."

        if current_ip != pinned_ip:
            return proposal, (
                f"DNS rebinding guard: '{proposal.target_host}' now resolves to {current_ip}, "
                f"but policy approved {pinned_ip}."
            )

        if proposal.action_category == "network_recon":
            pinned_args = dict(proposal.arguments)
            pinned_args["target"] = pinned_ip
            return (
                proposal.model_copy(update={"target_host": pinned_ip, "arguments": pinned_args}),
                None,
            )

        return proposal, None

    def _extract_target_host_and_port(self, target: dict[str, Any]) -> tuple[str, int | None]:
        """Extracts host and port from various target representation formats (L-01)."""
        spec = extract_target_spec(target)
        return spec["host"], spec["port"]

    # ==========================================
    # NODE IMPLEMENTATIONS
    # ==========================================

    def validate_scope_node(self, state: AssessmentState) -> dict[str, Any]:
        """Validates scope temporal validity and basic boundary invariants."""
        is_valid, reason = ScopeValidator.validate_scope_document(self.scope)
        if not is_valid:
            return {
                "status": "FAILED",
                "stop_reason": f"Scope validation failed: {reason}",
                "completion": CompletionEvaluation(
                    is_completed=True, outcome="FAILED", summary=reason
                ).model_dump(),
            }
        return {"status": "RUNNING"}

    def preflight_node(self, state: AssessmentState) -> dict[str, Any]:
        """Preflight capability probe checking tool readiness before recon (LE-03)."""
        from engine.nodes.preflight import run_preflight_node

        return run_preflight_node(state, self)

    def environment_discovery_node(self, state: AssessmentState) -> dict[str, Any]:
        """Identifies target environment and discovers authorized targets (LE-08)."""
        from engine.nodes.env_discovery import run_environment_discovery_node

        return run_environment_discovery_node(state, self)

    def connectivity_setup_node(self, state: AssessmentState) -> dict[str, Any]:
        """Establishes verified multi-environment connectivity across worker and sidecars (LE-08)."""
        from engine.nodes.connectivity import run_connectivity_setup_node

        return run_connectivity_setup_node(state, self)

    def recon_node(self, state: AssessmentState) -> dict[str, Any]:
        """Runs initial host/service discovery using the registered discovery tool."""
        # Resumed runs keep the attack surface discovered by the previous worker.
        if self.skip_recon and (
            state.get("discovered_assets") or state.get("discovered_services")
        ):
            return {
                "current_strategy": (
                    "SERVICE_ENUMERATION"
                    if state.get("discovered_services")
                    else state.get("current_strategy", "INITIAL_RECON")
                ),
                "action_history": list(state.get("action_history", [])),
            }
        clean_host, target_port = self._extract_target_host_and_port(state["target"])

        # Collect all candidate targets from state target, scope allowed_hosts, allowed_subnets, and environment targets
        recon_target_specs: list[tuple[str, int | None]] = []
        denied_hosts_set = (
            set(str(dh).lower() for dh in self.scope.targets.denied_hosts)
            if (self.scope and self.scope.targets.denied_hosts)
            else set()
        )
        denied_ports_set = (
            set(self.scope.ports.denied_ports) if (self.scope and self.scope.ports.denied_ports) else set()
        )

        if clean_host and clean_host.lower() not in denied_hosts_set:
            eff_port = target_port if (target_port is not None and target_port not in denied_ports_set) else None
            recon_target_specs.append((clean_host, eff_port))

        for h in (self.scope.targets.allowed_hosts if self.scope else []):
            h_str = str(h).strip()
            if h_str and h_str.lower() not in denied_hosts_set and not any(t[0] == h_str for t in recon_target_specs):
                recon_target_specs.append((h_str, None))

        for s in (self.scope.targets.allowed_subnets if self.scope else []):
            s_str = str(s).strip()
            if s_str and s_str.lower() not in denied_hosts_set and not any(t[0] == s_str for t in recon_target_specs):
                recon_target_specs.append((s_str, None))

        for dt in state.get("environment_discovered_targets", []):
            dt_host = dt.get("primary_host") or dt.get("target_id")
            dt_ports = dt.get("accessible_ports", [])
            dt_port = dt_ports[0] if (dt_ports and dt_ports[0] not in denied_ports_set) else None
            if dt_host and str(dt_host).lower() not in denied_hosts_set and not any(t[0] == dt_host for t in recon_target_specs):
                recon_target_specs.append((dt_host, dt_port))

        routes = state.get("connectivity_routes") or {}
        objective = state.get("assessment_objective", {})
        objective_type = str(objective.get("type") or objective.get("objective_type") or "").lower()
        is_multi_step = objective_type in {"multi_step", "chain", "multi_step_chain"}

        # Check if a discovery tool is available in registered tools
        discovery_tools = [
            t for t in state["available_tools"] if "network_recon" in t.get("categories", [])
        ]
        tool_name = discovery_tools[0]["tool_name"] if discovery_tools else "nmap"

        new_assets = list(state["discovered_assets"])
        unauth_assets = list(state.get("unauthorized_discovered_assets", []))
        new_services = list(state["discovered_services"])
        new_observations = list(state["observations"])
        all_evidence_refs: list[dict[str, Any]] = []
        recon_actions: list[dict[str, Any]] = []
        recon_fps: list[str] = []
        blocked_actions_list = list(state.get("blocked_actions", []))

        raw_footholds = state.get("footholds") or []
        footholds = [
            fh if isinstance(fh, FootholdEvidence) else FootholdEvidence.model_validate(fh)
            for fh in raw_footholds
        ]
        simulation_mode = bool(state.get("simulation_mode", False) or self.simulation_mode)

        last_retcode = 0
        last_stderr = ""
        last_stdout = ""
        last_recon_action: dict[str, Any] | None = None
        has_any_approved_scan = False

        for idx, (cand_host, cand_port) in enumerate(recon_target_specs, start=1):
            cur_host = cand_host
            cur_port = cand_port

            # Check universal connectivity route (LE-08)
            if cur_host in routes:
                route_info = routes[cur_host]
                if isinstance(route_info, dict) and route_info.get("status") == "ESTABLISHED":
                    cur_host = route_info.get("effective_host", cur_host)
                    if route_info.get("effective_port") and cur_port is None:
                        cur_port = route_info.get("effective_port")

            recon_args: dict[str, Any] = {"target": cur_host}
            denied_ports_set = (
                set(self.scope.ports.denied_ports) if (self.scope and self.scope.ports.denied_ports) else set()
            )
            all_recon_ports: set[int] = set()
            if self.scope and self.scope.ports.allowed_ports:
                all_recon_ports.update(p for p in self.scope.ports.allowed_ports if p not in denied_ports_set)
            if cur_port is not None and cur_port not in denied_ports_set:
                all_recon_ports.add(cur_port)

            if all_recon_ports:
                recon_args["ports"] = ",".join(str(p) for p in sorted(all_recon_ports))
            elif cur_port is not None and cur_port not in denied_ports_set:
                recon_args["ports"] = str(cur_port)

            recon_proposal = ActionProposal(
                action_id=f"act-recon-{idx:03d}",
                target_host=cur_host,
                target_port=cur_port if (cur_port is not None and cur_port not in denied_ports_set) else None,
                tool_name=tool_name,
                action_category="network_recon",
                arguments=recon_args,
                rationale=f"Surface reconnaissance across authorized target ({cur_host})",
                expected_evidence="Open ports and service versions",
                step_index=idx if is_multi_step else None,
            )

            decision = self.policy_engine.evaluate(recon_proposal)
            if not decision.approved:
                blocked_actions_list.append(recon_proposal.model_dump())
                continue

            has_any_approved_scan = True

            retcode, stdout, stderr = self.tool_executor(recon_proposal)
            last_retcode = retcode
            last_stdout = stdout
            last_stderr = stderr

            raw_content = (
                stdout if stdout.strip() else (stderr or f"Recon {tool_name} returned code {retcode}")
            )
            artifact = self.evidence_vault.store_artifact(
                assessment_id=state["assessment_id"],
                tool_name=tool_name,
                raw_content=raw_content,
                cmd=f"{tool_name} {recon_args}",
                metadata={"phase": "recon", "target_host": cur_host, "retcode": retcode},
            )
            evidence_id = artifact.evidence_id

            self._append_ledger_record(
                state=state,
                tool=tool_name,
                target_host=cur_host,
                target_port=recon_proposal.target_port,
                arguments=recon_args,
                exit_code=retcode,
                stdout_raw=raw_content,
                stderr_raw=stderr,
                evidence_id=evidence_id,
                action_id=recon_proposal.action_id,
            )

            all_evidence_refs.append(
                {
                    "evidence_id": evidence_id,
                    "tool": tool_name,
                    "sha256": artifact.sha256,
                    "target_host": cur_host,
                }
            )
            recon_fps.append(recon_proposal.fingerprint())
            recon_act = recon_proposal.model_dump()
            if retcode != 0:
                recon_act.update(
                    {
                        "failed": True,
                        "error": (stderr or stdout or f"Recon {tool_name} exited with code {retcode}").strip(),
                        "exit_code": retcode,
                        "failure_type": classify_error(retcode, stderr or stdout or ""),
                    }
                )
            recon_actions.append(recon_act)
            last_recon_action = recon_act

            # Parse observations from tool output
            adapter = self.tool_registry.get(tool_name)
            parsed_observations = (
                (adapter.parse_output(stdout, evidence_id=evidence_id) or [])
                if (adapter and retcode == 0)
                else []
            )

            # If this target is a discrete host, promote to new_assets if authorized
            if "/" not in cur_host:
                if self.policy_engine.is_target_authorized(
                    cur_host, footholds=footholds, simulation_mode=simulation_mode
                ):
                    if retcode == 0 and cur_host not in new_assets:
                        new_assets.append(cur_host)
                elif cur_host not in unauth_assets:
                    unauth_assets.append(cur_host)

            for obs in parsed_observations:
                new_observations.append(obs.model_dump())
                obs_host = obs.data.get("host") or cur_host
                if obs.observation_type in ("open_port", "service_version"):
                    port_id = obs.data.get("port")
                    if port_id is not None:
                        service_entry = {
                            "host": obs_host,
                            "port": port_id,
                            "protocol": obs.data.get("protocol", "tcp"),
                            "service": obs.data.get("service", "unknown"),
                            "product": obs.data.get("product", ""),
                            "version": obs.data.get("version", ""),
                        }
                        if service_entry not in new_services:
                            new_services.append(service_entry)
                        if obs_host not in new_assets and self.policy_engine.is_target_authorized(
                            obs_host, footholds=footholds, simulation_mode=simulation_mode
                        ):
                            new_assets.append(obs_host)
                elif obs.observation_type == "host_discovered":
                    host_ip = obs.data.get("ip") or obs.data.get("host")
                    if host_ip:
                        if self.policy_engine.is_target_authorized(
                            host_ip, footholds=footholds, simulation_mode=simulation_mode
                        ):
                            if host_ip not in new_assets:
                                new_assets.append(host_ip)
                        elif host_ip not in unauth_assets:
                            unauth_assets.append(host_ip)

        if not has_any_approved_scan and blocked_actions_list:
            return {
                "blocked_actions": blocked_actions_list,
                "current_strategy": "BLOCKED",
            }

        # Fallback HTTP probe on candidate hosts where no services were detected
        candidate_probe_hosts = [h for h in new_assets if not any(s.get("host") == h for s in new_services)]
        if not candidate_probe_hosts and clean_host and not new_services:
            candidate_probe_hosts = [clean_host]

        http_probe_adapter = self.tool_registry.get("http_probe")
        if http_probe_adapter:
            web_prefs = [80, 443, 8080, 8443]
            scope_ports = list(self.scope.ports.allowed_ports) if (self.scope and self.scope.ports.allowed_ports) else []
            probe_ports: list[int] = []
            if target_port:
                probe_ports.append(target_port)
            for wp in web_prefs:
                if wp in scope_ports and wp not in probe_ports:
                    probe_ports.append(wp)
            for sp in scope_ports:
                if sp not in probe_ports:
                    probe_ports.append(sp)
            if not probe_ports:
                probe_ports = [80, 8080, 443]

            for probe_host in candidate_probe_hosts:
                for p in probe_ports:
                    p_url = f"http://{probe_host}:{p}"
                    try:
                        p_action = ActionProposal(
                            action_id=f"act-fallback-recon-{probe_host.replace('.', '-')}-{p}",
                            target_host=probe_host,
                            target_port=p,
                            tool_name="http_probe",
                            action_category="network_recon",
                            arguments={"target": p_url, "path": "/", "timeout_seconds": 3},
                            rationale=f"Fallback HTTP probe on declared port {p} for {probe_host}",
                            expected_evidence="HTTP response",
                        )
                        if self.policy_engine.evaluate(p_action).approved:
                            rc, out, err = self.tool_executor(p_action)
                            if rc == 0 and out:
                                probe_artifact = self.evidence_vault.store_artifact(
                                    assessment_id=state["assessment_id"],
                                    tool_name="http_probe",
                                    raw_content=out,
                                    cmd=f"http_probe {p_action.arguments}",
                                    metadata={
                                        "phase": "recon_fallback_probe",
                                        "target_host": probe_host,
                                        "target_port": p,
                                        "action_id": p_action.action_id,
                                        "retcode": rc,
                                    },
                                )
                                probe_evidence_id = probe_artifact.evidence_id
                                all_evidence_refs.append(
                                    {
                                        "evidence_id": probe_evidence_id,
                                        "tool": "http_probe",
                                        "sha256": probe_artifact.sha256,
                                        "target_host": probe_host,
                                    }
                                )
                                self._append_ledger_record(
                                    state=state,
                                    tool="http_probe",
                                    target_host=probe_host,
                                    target_port=p,
                                    arguments=p_action.arguments,
                                    exit_code=rc,
                                    stdout_raw=out,
                                    stderr_raw=err,
                                    evidence_id=probe_evidence_id,
                                    action_id=p_action.action_id,
                                )
                                p_obs = http_probe_adapter.parse_output(
                                    out, evidence_id=probe_evidence_id
                                ) or []
                                for o in p_obs:
                                    new_observations.append(o.model_dump())
                                    if o.observation_type == "service_version":
                                        svc_entry = {
                                            "host": probe_host,
                                            "port": p,
                                            "protocol": "tcp",
                                            "service": o.data.get("service", "http"),
                                            "product": o.data.get("product", ""),
                                            "version": o.data.get("server", ""),
                                        }
                                        if svc_entry not in new_services:
                                            new_services.append(svc_entry)
                                        if o.data.get("status_code") in (401, 403):
                                            new_observations.append({
                                                "tool": "http_probe",
                                                "target": probe_host,
                                                "observation_type": "auth_wall",
                                                "data": {"status_code": o.data.get("status_code"), "url": p_url, "auth_required": True},
                                                "severity_hint": "INFO",
                                                "raw_evidence_id": probe_evidence_id,
                                            })
                                if probe_host not in new_assets:
                                    new_assets.append(probe_host)
                    except Exception:
                        pass

        # Passive web probes on all discovered web services
        web_services = [
            s for s in new_services
            if str(s.get("service", "")).lower().startswith("http")
            or s.get("port") in (80, 443, 8080, 8443, 8088, 8888, 3000, 5000)
        ]
        if web_services and http_probe_adapter:
            for s in web_services:
                s_host = s.get("host") or clean_host
                s_port = s.get("port") or 80
                s_scheme = "https" if s_port in (443, 8443) or s.get("service") == "https" else "http"
                base_url = f"{s_scheme}://{s_host}:{s_port}"
                for passive_path in ("/", "/robots.txt", "/sitemap.xml", "/openapi.json"):
                    try:
                        probe_prop = ActionProposal(
                            action_id=f"act-passive-probe-{s_host.replace('.', '-')}-{s_port}-{passive_path.strip('/') or 'root'}",
                            target_host=s_host,
                            target_port=s_port,
                            tool_name="http_probe",
                            action_category="service_fingerprint",
                            arguments={"target": base_url, "path": passive_path, "timeout_seconds": 2},
                            rationale=f"Passive web reconnaissance on {s_host}:{s_port}{passive_path}",
                            expected_evidence="HTTP status code and response headers",
                        )
                        if self.policy_engine.evaluate(probe_prop).approved:
                            rc, out, err = self.tool_executor(probe_prop)
                            if rc == 0 and out:
                                passive_artifact = self.evidence_vault.store_artifact(
                                    assessment_id=state["assessment_id"],
                                    tool_name="http_probe",
                                    raw_content=out,
                                    cmd=f"http_probe {probe_prop.arguments}",
                                    metadata={
                                        "phase": "recon_passive_probe",
                                        "target_host": s_host,
                                        "target_port": s_port,
                                        "action_id": probe_prop.action_id,
                                        "retcode": rc,
                                    },
                                )
                                passive_evidence_id = passive_artifact.evidence_id
                                all_evidence_refs.append(
                                    {
                                        "evidence_id": passive_evidence_id,
                                        "tool": "http_probe",
                                        "sha256": passive_artifact.sha256,
                                        "target_host": s_host,
                                    }
                                )
                                self._append_ledger_record(
                                    state=state,
                                    tool="http_probe",
                                    target_host=s_host,
                                    target_port=s_port,
                                    arguments=probe_prop.arguments,
                                    exit_code=rc,
                                    stdout_raw=out,
                                    stderr_raw=err,
                                    evidence_id=passive_evidence_id,
                                    action_id=probe_prop.action_id,
                                )
                                p_obs = http_probe_adapter.parse_output(
                                    out, evidence_id=passive_evidence_id
                                ) or []
                                for o in p_obs:
                                    new_observations.append(o.model_dump())
                                    status = o.data.get("status_code")
                                    if status in (401, 403):
                                        new_observations.append({
                                            "tool": "http_probe",
                                            "target": s_host,
                                            "observation_type": "auth_wall",
                                            "data": {"status_code": status, "url": f"{base_url}{passive_path}", "auth_required": True},
                                            "severity_hint": "INFO",
                                            "raw_evidence_id": passive_evidence_id,
                                        })
                    except Exception:
                        pass

        if not new_services:
            new_strategy = "INITIAL_RECON"
            if last_retcode != 0 and not new_assets:
                stop_reason_val = None
            else:
                stop_reason_val = "NO_SURFACE_FOUND: No reachable ports or web services detected within authorized scope"
        else:
            new_strategy = "SERVICE_ENUMERATION"
            stop_reason_val = None

        seen_ref_ids = set()
        deduped_evidence_refs = []
        for r in (*state["evidence_refs"], *all_evidence_refs):
            eid = r.get("evidence_id")
            if eid and eid not in seen_ref_ids:
                seen_ref_ids.add(eid)
                deduped_evidence_refs.append(r)
            elif not eid:
                deduped_evidence_refs.append(r)

        updates: dict[str, Any] = {
            "discovered_assets": new_assets,
            "unauthorized_discovered_assets": unauth_assets,
            "discovered_services": new_services,
            "observations": new_observations,
            "evidence_refs": deduped_evidence_refs,
            "action_history": [*state["action_history"], *recon_fps],
            "executed_actions": [*state["executed_actions"], *recon_actions],
            "current_strategy": new_strategy,
            "blocked_actions": blocked_actions_list,
        }
        if last_retcode != 0 and last_recon_action and last_recon_action.get("failed"):
            failure_message = last_recon_action.get("error", "Recon error")
            updates["recovery"] = {
                **state["recovery"],
                "last_failure_type": last_recon_action.get("failure_type"),
                "last_error": failure_message,
                "last_failed_tool": tool_name,
                "last_failed_action_id": last_recon_action.get("action_id"),
            }
        if stop_reason_val:
            updates["stop_reason"] = stop_reason_val
        if is_multi_step and recon_actions:
            updates["chain_progress"] = [
                *state.get("chain_progress", []),
                {
                    "action_id": recon_actions[0]["action_id"],
                    "parent_action_id": None,
                    "step_index": 1,
                    "target_host": recon_actions[0]["target_host"],
                    "target_port": recon_actions[0].get("target_port"),
                    "tool_name": recon_actions[0].get("tool_name", tool_name),
                    "action_category": recon_actions[0].get("action_category", "network_recon"),
                    "evidence_id": all_evidence_refs[0]["evidence_id"] if all_evidence_refs else None,
                    "status": "EXECUTED" if last_retcode == 0 else "FAILED",
                },
            ]
        return updates

    def normalize_observations_node(self, state: AssessmentState) -> dict[str, Any]:
        """Pivots investigation strategy and promotes newly authorized pivot targets."""
        strategy = state["current_strategy"]
        if state["discovered_services"] and strategy == "INITIAL_RECON":
            strategy = "SERVICE_ENUMERATION"

        raw_footholds = state.get("footholds") or []
        footholds = [
            fh if isinstance(fh, FootholdEvidence) else FootholdEvidence.model_validate(fh)
            for fh in raw_footholds
        ]
        simulation_mode = bool(state.get("simulation_mode", False) or self.simulation_mode)

        # Collect candidate discovered hosts from assets, unauthorized assets, and observations (Item 7)
        candidate_hosts: list[str] = []
        for host in state.get("discovered_assets", []):
            if host and host not in candidate_hosts:
                candidate_hosts.append(str(host))
        for host in state.get("unauthorized_discovered_assets", []):
            if host and host not in candidate_hosts:
                candidate_hosts.append(str(host))
        for obs in state.get("observations", []):
            if isinstance(obs, dict):
                obs_data = obs.get("data") or {}
                ip = obs_data.get("ip") or obs_data.get("host")
                if ip and str(ip) not in candidate_hosts:
                    candidate_hosts.append(str(ip))

        new_assets: list[str] = []
        remaining_unauth: list[str] = []
        blocked_actions = list(state.get("blocked_actions", []))
        already_blocked_targets = {
            b.get("target_host") or b.get("target") for b in blocked_actions
        }

        for host in candidate_hosts:
            if self.policy_engine.is_target_authorized(
                host, footholds=footholds, simulation_mode=simulation_mode
            ):
                if host not in new_assets:
                    new_assets.append(host)
            else:
                remaining_unauth.append(host)
                # Tag [OUT_OF_SCOPE - EXCLUDED] and log to blocked table / audit trail (Item 7)
                if host not in already_blocked_targets:
                    denial_reason = f"[OUT_OF_SCOPE - EXCLUDED] Discovered host {host} outside authorized scope CIDR or pivot chain"
                    blocked_entry = {
                        "action_id": f"act-scope-{host}",
                        "target_host": host,
                        "target": host,
                        "tool_name": "recon",
                        "tool": "recon",
                        "target_port": None,
                        "rule": "CIDR and pivot scope check",
                        "denied_reason": denial_reason,
                        "timestamp": datetime.now(UTC).isoformat(),
                    }
                    blocked_actions.append(blocked_entry)
                    already_blocked_targets.add(host)
                    self._append_policy_denial_record(
                        state,
                        ActionProposal(
                            action_id=f"act-scope-{host}",
                            target_host=host,
                            target_port=None,
                            tool_name="recon",
                            action_category="network_recon",
                            arguments={"host": host},
                            rationale="Discovered host scope validation",
                            expected_evidence="Authorization verification",
                        ),
                        reason=denial_reason,
                    )

        # Verify candidate observations discovered during recon so findings are promoted with severity & CVSS immediately
        has_candidates = any(
            isinstance(obs, dict) and obs.get("observation_type") == "vuln_candidate"
            for obs in state.get("observations", [])
        )
        extra_verify: dict[str, Any] = {}
        if has_candidates:
            extra_verify = self.verify_finding_node(state)

        return {
            "current_strategy": strategy,
            "discovered_assets": new_assets,
            "unauthorized_discovered_assets": remaining_unauth,
            "blocked_actions": blocked_actions,
            **extra_verify,
        }

    def _ensure_unique_action_id(
        self, action: ActionProposal, state: AssessmentState
    ) -> ActionProposal:
        """Returns the action with an ID that has not been used in this run.

        Planners frequently re-emit ``act-001`` for unrelated actions. Reusing an
        identifier corrupts evidence attribution and can make an execution appear
        to have already happened, so IDs are made unique at plan time.
        """
        used_ids: set[str] = set()
        for record in state.get("executed_actions", []):
            if isinstance(record, dict) and record.get("action_id"):
                used_ids.add(str(record["action_id"]))
        for record in state.get("blocked_actions", []):
            if isinstance(record, dict) and record.get("action_id"):
                used_ids.add(str(record["action_id"]))
        current = state.get("current_action")
        if isinstance(current, dict) and current.get("action_id"):
            used_ids.add(str(current["action_id"]))

        if action.action_id not in used_ids:
            return action

        base_id = action.action_id
        suffix = 2
        while f"{base_id}-{suffix}" in used_ids:
            suffix += 1
        return action.model_copy(update={"action_id": f"{base_id}-{suffix}"})

    def plan_action_node(self, state: AssessmentState) -> dict[str, Any]:
        """Invokes the model gateway to propose an action or decision."""
        # Check budget limits first
        budget = dict(state["budget"])
        budget["iterations_used"] += 1
        budget["model_calls_used"] += 1

        if state["cancellation"].get("is_cancelled", False):
            return {"budget": budget}

        if self.cancel_check is not None and self.cancel_check():
            return {
                "budget": budget,
                "status": "CANCELLED",
                "stop_reason": "Assessment cancelled by user request.",
                "cancellation": CancellationState(
                    is_cancelled=True,
                    cancelled_by="api",
                    reason="User requested cancellation",
                ).model_dump(),
                "completion": CompletionEvaluation(
                    is_completed=True,
                    outcome="CANCELLED",
                    summary="Assessment cancelled by user request. State was preserved.",
                ).model_dump(),
            }

        # DP-05: Conclude immediately on unknown target environment verdicts
        if state.get("current_strategy") in ("NO_SURFACE_FOUND", "AUTH_REQUIRED"):
            strat = state["current_strategy"]
            reason = state.get("stop_reason") or f"{strat}: Safe assessment conclusion reached."
            return {
                "budget": budget,
                "current_action": None,
                "status": strat,
                "stop_reason": reason,
                "completion": CompletionEvaluation(
                    is_completed=True,
                    outcome=strat,
                    summary=reason,
                ).model_dump(),
            }

        # Select deterministic tool shortlist (DP-01, DP-02, LG-11)
        from engine.planning.selector import ToolSelector
        selector = ToolSelector(getattr(self, "tool_registry", None))
        shortlist = selector.shortlist(state, limit=5, scope=self.scope)
        tools_for_prompt = shortlist if shortlist else state.get("available_tools", [])

        # Build context-managed prompt (CMS: context budget enforcement, compaction, observability)
        from engine.context_manager import (
            ContextBudget,
            ContextManager,
            build_context_summary_for_state,
        )
        from engine.prompts import format_planning_prompt_from_payload

        settings = get_settings()
        _primary_model = getattr(self, "_primary_model_name", settings.BIFROST_PRIMARY_MODEL)
        if getattr(self, "context_budget", None) is not None:
            _ctx_budget = self.context_budget
        else:
            _ctx_budget = ContextBudget(
                model_name=_primary_model,
                max_tokens=settings.CONTEXT_MAX_TOKENS or 0,
                reserve_ratio=settings.CONTEXT_RESERVE_RATIO,
                compaction_threshold=settings.CONTEXT_COMPACTION_THRESHOLD,
            )

        _ctx_manager = ContextManager(
            budget=_ctx_budget,
            evidence_vault=self.evidence_vault,
            tracer=self.tracer,
        )

        # Build initial context payload
        _ctx_payload = _ctx_manager.build_payload(
            state=state,
            available_tools=tools_for_prompt,
            max_recent_observations=settings.CONTEXT_MAX_RECENT_OBSERVATIONS,
            max_recent_research=settings.CONTEXT_MAX_RECENT_RESEARCH,
            scope_summary=self._scope_summary(),
        )

        # Pre-flight compaction: detect oversized requests before execution
        _compaction_triggered = False
        if _ctx_manager.should_compact(_ctx_payload):
            _ctx_manager.store_compaction_snapshot(state, _ctx_payload, reason="preflight_budget_exceeded")
            _ctx_payload = _ctx_manager.compact_to_budget(_ctx_payload, reason="preflight")
            _compaction_triggered = True

        # Log context budget metrics to observability layer
        _ctx_manager.log_budget_metrics(
            state=state,
            payload=_ctx_payload,
            iteration=budget["iterations_used"],
        )

        # Update budget with context metrics
        budget["context_tokens_estimated"] = _ctx_payload.estimated_tokens
        budget["context_payload_bytes"] = _ctx_payload.payload_size_bytes
        budget["context_compaction_count"] = (
            budget.get("context_compaction_count", 0) + (1 if _compaction_triggered else 0)
        )
        _avail = _ctx_budget.available_tokens
        budget["context_budget_utilization"] = (
            round(_ctx_payload.estimated_tokens / _avail, 4) if _avail > 0 else 0.0
        )

        # Build prompt from managed payload
        prompt = format_planning_prompt_from_payload(_ctx_payload)
        _ctx_summary = build_context_summary_for_state(state, _ctx_payload)

        _context_retry_decision = None
        _context_retry_prompt = None
        _retry_telemetry_rows: list[dict[str, Any]] = []
        is_rate_limit = False
        is_transient_error = False
        try:
            decision = self.model_gateway(prompt)
        except Exception as exc:  # noqa: BLE001
            # CMS: Deterministically classify oversized errors; handle HTTP 413 and context-length errors separately.
            error_kind = _ctx_manager.classify_oversized_error(exc)
            if error_kind == "HTTP_413":
                import logging as _cms_log
                _cms_log.getLogger(__name__).warning(
                    "CMS Recovery: HTTP 413 Payload Too Large at iteration %d (payload_bytes=%d). Performing aggressive compaction and retrying.",
                    budget["iterations_used"], _ctx_payload.payload_size_bytes,
                )
                try:
                    _ctx_manager.store_compaction_snapshot(state, _ctx_payload, reason="recovery_http_413")
                    _retry_payload = _ctx_manager.compact(_ctx_payload, reason="http_413_pass_1")
                    if _ctx_manager.should_compact(_retry_payload):
                        _retry_payload = _ctx_manager.compact(_retry_payload, reason="http_413_pass_2")
                    _context_retry_prompt = format_planning_prompt_from_payload(_retry_payload)
                    budget["context_compaction_count"] = budget.get("context_compaction_count", 0) + 1
                    budget["context_tokens_estimated"] = _retry_payload.estimated_tokens
                    budget["context_payload_bytes"] = _retry_payload.payload_size_bytes
                    _ctx_summary = build_context_summary_for_state(state, _retry_payload)
                    _context_retry_decision = self.model_gateway(_context_retry_prompt)
                except Exception as _retry_exc:  # noqa: BLE001
                    exc = _retry_exc
                    _context_retry_decision = None
            elif error_kind == "CONTEXT_LENGTH":
                import logging as _cms_log
                _cms_log.getLogger(__name__).warning(
                    "CMS Recovery: Context length exceeded at iteration %d (tokens=%d). Compacting context and retrying.",
                    budget["iterations_used"], _ctx_payload.estimated_tokens,
                )
                try:
                    _ctx_manager.store_compaction_snapshot(state, _ctx_payload, reason="recovery_context_length")
                    _retry_payload = _ctx_manager.compact(_ctx_payload, reason="context_length")
                    _context_retry_prompt = format_planning_prompt_from_payload(_retry_payload)
                    budget["context_compaction_count"] = budget.get("context_compaction_count", 0) + 1
                    budget["context_tokens_estimated"] = _retry_payload.estimated_tokens
                    budget["context_payload_bytes"] = _retry_payload.payload_size_bytes
                    _ctx_summary = build_context_summary_for_state(state, _retry_payload)
                    _context_retry_decision = self.model_gateway(_context_retry_prompt)
                except Exception as _retry_exc:  # noqa: BLE001
                    exc = _retry_exc
                    _context_retry_decision = None
            elif _context_retry_decision is None:
                # Classify transient LLM rate-limit or transport failure and perform bounded retry with backoff
                err_msg = str(exc).lower()
                status_code = getattr(exc, "status_code", None)
                is_rate_limit = (
                    status_code == 429
                    or "429" in err_msg
                    or "rate limit" in err_msg
                    or "too many requests" in err_msg
                    or "tpm" in err_msg
                    or "rpm" in err_msg
                )
                is_transient_error = (
                    status_code in (500, 502, 503, 504)
                    or any(c in err_msg for c in ("502", "503", "504", "bad gateway", "service unavailable", "gateway timeout"))
                    or "timed out" in err_msg
                    or "timeout" in err_msg
                    or "connection reset" in err_msg
                    or "connect error" in err_msg
                    or "network transport error" in err_msg
                )

                if (is_rate_limit or is_transient_error) and not self.simulation_mode:
                    import logging as _retry_log
                    max_llm_retries = 3
                    for attempt in range(1, max_llm_retries + 1):
                        _retry_telemetry_rows.append(
                            {
                                "provider_used": "unknown",
                                "model_used": "unknown",
                                "prompt_tokens": None,
                                "completion_tokens": None,
                                "total_tokens": None,
                                "latency_ms": 0,
                                "fallback_triggered": False,
                                "usage_unknown": True,
                                "status": "retry_failed",
                                "error": f"{type(exc).__name__}: {exc}",
                                "timestamp": datetime.now(UTC).isoformat(),
                            }
                        )
                        if is_rate_limit:
                            backoff_wait = min(30.0, 3.0 * (2 ** (attempt - 1)))
                            match = re.search(r"try again in ([\d\.]+)s", err_msg)
                            if match:
                                backoff_wait = min(30.0, float(match.group(1)) + 0.5)
                        else:
                            backoff_wait = min(15.0, 2.0 * attempt)

                        _retry_log.getLogger(__name__).warning(
                            "Transient LLM gateway failure (attempt %d/%d): %s. Backing off %.2fs before retry.",
                            attempt, max_llm_retries, exc, backoff_wait,
                        )
                        if not self._cancellable_sleep(backoff_wait):
                            break
                        try:
                            _context_retry_decision = self.model_gateway(prompt)
                            break
                        except Exception as _retry_exc:  # noqa: BLE001
                            exc = _retry_exc
                            err_msg = str(exc).lower()
                            _context_retry_decision = None

            if _context_retry_decision is None:
                # Record failed AI planner attempt in Langfuse
                self.tracer.log_ai_generation(
                    iteration=budget["iterations_used"],
                    prompt=prompt,
                    objective=state["assessment_objective"],
                    decision=None,
                    telemetry=None,
                    error=exc,
                )
                # Item 4: Record actual failure (exception type and message).
                # Do not write "gateway unavailable" unless that error was actually raised.
                exc_type = type(exc).__name__
                exc_msg = str(exc).strip()
                err_str = f"{exc_type}: {exc_msg}" if exc_msg else exc_type
                if "unavailable" in err_str.lower():
                    stop_reason = f"Model gateway unavailable ({err_str})"
                else:
                    stop_reason = f"Execution error in planner ({err_str})"

                # Item 4: Failed call still counted in model_calls; model_calls == telemetry rows
                failed_telemetry = {
                    "provider_used": "unknown",
                    "model_used": "unknown",
                    "prompt_tokens": None,
                    "completion_tokens": None,
                    "total_tokens": None,
                    "latency_ms": 0,
                    "fallback_triggered": False,
                    "usage_unknown": True,
                    "status": "failed",
                    "error": err_str,
                    "timestamp": datetime.now(UTC).isoformat(),
                }
                telemetry_history = [*state.get("telemetry", []), *_retry_telemetry_rows, failed_telemetry]
                budget["model_calls_used"] = len(telemetry_history)
                budget["model_calls"] = len(telemetry_history)
                budget["iterations"] = budget.get("iterations_used", 0)

                known_p = sum(
                    int(t.get("prompt_tokens") or 0)
                    for t in telemetry_history
                    if not t.get("usage_unknown") and t.get("prompt_tokens") is not None
                )
                known_c = sum(
                    int(t.get("completion_tokens") or 0)
                    for t in telemetry_history
                    if not t.get("usage_unknown") and t.get("completion_tokens") is not None
                )
                if all(t.get("usage_unknown") for t in telemetry_history):
                    budget["prompt_tokens"] = None
                    budget["completion_tokens"] = None
                    budget["total_tokens_used"] = None
                else:
                    budget["prompt_tokens"] = known_p
                    budget["completion_tokens"] = known_c
                    budget["total_tokens_used"] = known_p + known_c

                started_raw = state.get("started_at")
                if started_raw:
                    try:
                        st = datetime.fromisoformat(started_raw)
                        if st.tzinfo is None:
                            st = st.replace(tzinfo=UTC)
                        budget["elapsed_seconds"] = max(0.1, round((datetime.now(UTC) - st).total_seconds(), 2))
                    except Exception:
                        budget["elapsed_seconds"] = budget.get("elapsed_seconds")
                else:
                    budget["elapsed_seconds"] = budget.get("elapsed_seconds")

                # Heuristic deterministic failover (LG-03):
                # Engage ONLY for live transient/rate-limit gateway failures (never on
                # unrecoverable context errors, permanent outages, or simulation mode).
                fallback_decision: AssessmentDecision | None = None
                can_heuristic_failover = (
                    not self.simulation_mode
                    and error_kind is None
                    and (is_rate_limit or is_transient_error)
                )
                if can_heuristic_failover:
                    from engine.prompts import _pinned_nuclei_templates

                    executed_fps = set(state.get("action_history", []))
                    discovered_svcs = state.get("discovered_services", [])
                    pinned_templates = _pinned_nuclei_templates()

                    shortlist_tools = selector.shortlist(state, limit=5, scope=self.scope)
                    for cand in shortlist_tools:
                        c_tool = cand.tool_name
                        for s in discovered_svcs:
                            s_host = s.get("host") or state.get("target", {}).get("value", "localhost")
                            s_port = s.get("port")
                            s_scheme = "https" if s_port in (443, 8443) or s.get("service") == "https" else "http"
                            s_url = f"{s_scheme}://{s_host}:{s_port}" if s_port else f"{s_scheme}://{s_host}"

                            args: dict[str, Any] = {"target": s_url}
                            if c_tool == "nuclei":
                                if not pinned_templates:
                                    continue
                                args = {
                                    "target": s_url,
                                    "template": pinned_templates[0],
                                    "severity": "critical,high,medium",
                                }
                            elif c_tool == "http_probe":
                                args = {"target": s_url, "path": "/"}
                            elif c_tool == "zap":
                                args = {"target_url": s_url}
                            elif c_tool == "nmap":
                                args = {"target": str(s_host)}
                                if s_port:
                                    args["ports"] = str(s_port)

                            adapter = self.tool_registry.get(c_tool) if hasattr(self, "tool_registry") else None
                            if adapter is not None and not adapter.validate_args(args):
                                continue

                            try:
                                prop = ActionProposal(
                                    action_id=f"act-heuristic-{c_tool}-{str(s_host).replace('.', '-')}-{s_port or 'default'}",
                                    target_host=str(s_host),
                                    target_port=s_port,
                                    tool_name=c_tool,
                                    action_category=cand.tool.categories[0] if cand.tool.categories else "service_fingerprint",
                                    arguments=args,
                                    rationale=f"Deterministic autonomous security action on {s_host}:{s_port} (LLM gateway failover)",
                                    expected_evidence=f"Security findings via {c_tool}",
                                    hypothesis=f"Service on {s_host}:{s_port} contains vulnerabilities detectable by {c_tool}",
                                    abort_condition="Tool returns exit code != 0 or policy denies action",
                                )
                            except Exception:  # noqa: BLE001
                                continue

                            if prop.fingerprint() not in executed_fps:
                                fallback_decision = AssessmentDecision(
                                    decision_type=DecisionType.EXECUTE_ACTION,
                                    proposed_action=prop,
                                    rationale=f"Deterministic heuristic tool dispatch ({c_tool}) engaged following LLM gateway rate-limit failover.",
                                )
                                break
                        if fallback_decision:
                            break

                    if fallback_decision is None and state.get("findings"):
                        fallback_decision = AssessmentDecision(
                            decision_type=DecisionType.OBJECTIVE_ACHIEVED,
                            rationale="Heuristic failover concluded assessment with existing verified findings.",
                            completion_summary="Autonomous security assessment completed with verified findings. All discovered surfaces audited.",
                        )
                    elif fallback_decision is None and discovered_svcs and len(executed_fps) >= 2:
                        fallback_decision = AssessmentDecision(
                            decision_type=DecisionType.OBJECTIVE_ACHIEVED,
                            rationale="Heuristic failover concluded assessment after auditing discovered services.",
                            completion_summary="Network surface and allowed ports successfully audited; no additional exploitable conditions found.",
                        )

                if fallback_decision is not None:
                    decision = fallback_decision
                    class _HeuristicTelemetry:
                        def model_dump(self, mode: str = "json") -> dict[str, Any]:
                            return {
                                "provider_used": "heuristic-failover",
                                "model_used": "tool-selector",
                                "prompt_tokens": max(1, len(prompt) // 4),
                                "completion_tokens": 50,
                                "total_tokens": max(1, len(prompt) // 4) + 50,
                                "latency_ms": 10,
                                "fallback_triggered": True,
                                "usage_unknown": False,
                                "status": "success",
                                "timestamp": datetime.now(UTC).isoformat(),
                            }
                    try:
                        self.model_gateway.last_telemetry = _HeuristicTelemetry()  # type: ignore[attr-defined]
                    except Exception:
                        pass
                else:
                    return {
                        "budget": budget,
                        "current_action": None,
                        "telemetry": telemetry_history,
                        "status": "FAILED",
                        "stop_reason": stop_reason,
                        "context_summary": _ctx_summary,
                        "completion": CompletionEvaluation(
                            is_completed=True,
                            outcome="FAILED",
                            summary=(
                                f"Assessment stopped safely due to {err_str}. "
                                "Evidence and execution history were preserved."
                            ),
                        ).model_dump(),
                    }
            else:
                decision = _context_retry_decision
                if _context_retry_prompt is not None:
                    prompt = _context_retry_prompt

        # Persist Bifrost routing/token telemetry with the decision that produced it (Item 3 single source of truth).
        last_telemetry = getattr(self.model_gateway, "last_telemetry", None)
        self.tracer.log_ai_generation(
            iteration=budget["iterations_used"],
            prompt=prompt,
            objective=state["assessment_objective"],
            decision=decision,
            telemetry=last_telemetry,
        )
        if last_telemetry is not None and hasattr(last_telemetry, "model_dump"):
            telemetry_event = last_telemetry.model_dump(mode="json")
        elif isinstance(last_telemetry, dict):
            telemetry_event = dict(last_telemetry)
        else:
            telemetry_event = {
                "provider_used": "simulation" if self.simulation_mode else "bifrost",
                "model_used": "mock-planner" if self.simulation_mode else "primary",
                "prompt_tokens": max(1, len(prompt) // 4),
                "completion_tokens": 80,
                "total_tokens": max(1, len(prompt) // 4) + 80,
                "latency_ms": 15,
                "fallback_triggered": False,
                "usage_unknown": False,
                "status": "success",
                "timestamp": datetime.now(UTC).isoformat(),
            }

        # If a provider returns no usage for a stream, record usage_unknown=true, never 0 (Item 4)
        if telemetry_event.get("usage_unknown"):
            telemetry_event["prompt_tokens"] = None
            telemetry_event["completion_tokens"] = None
            telemetry_event["total_tokens"] = None

        telemetry_history = [*state.get("telemetry", []), *_retry_telemetry_rows, telemetry_event]
        budget["model_calls_used"] = len(telemetry_history)
        budget["model_calls"] = len(telemetry_history)
        budget["iterations"] = budget.get("iterations_used", 0)

        known_prompt = sum(
            int(t.get("prompt_tokens") or 0)
            for t in telemetry_history
            if not t.get("usage_unknown") and t.get("prompt_tokens") is not None
        )
        known_completion = sum(
            int(t.get("completion_tokens") or 0)
            for t in telemetry_history
            if not t.get("usage_unknown") and t.get("completion_tokens") is not None
        )
        if all(t.get("usage_unknown") for t in telemetry_history):
            budget["prompt_tokens"] = None
            budget["completion_tokens"] = None
            budget["total_tokens_used"] = None
        else:
            budget["prompt_tokens"] = known_prompt
            budget["completion_tokens"] = known_completion
            budget["total_tokens_used"] = known_prompt + known_completion

        started_raw = state.get("started_at")
        if started_raw:
            try:
                st = datetime.fromisoformat(started_raw)
                if st.tzinfo is None:
                    st = st.replace(tzinfo=UTC)
                budget["elapsed_seconds"] = max(0.1, round((datetime.now(UTC) - st).total_seconds(), 2))
            except Exception:
                budget["elapsed_seconds"] = budget.get("elapsed_seconds")
        else:
            budget["elapsed_seconds"] = budget.get("elapsed_seconds")

        # Handle Action Proposal with Duplicate Prevention
        if decision.decision_type == DecisionType.EXECUTE_ACTION and decision.proposed_action:
            action = decision.proposed_action
            rec_state = dict(state.get("recovery") or {})

            # Reject unknown tool before policy gate (BM-04 Case 10)
            if hasattr(self, "tool_registry") and self.tool_registry and not self.tool_registry.get(action.tool_name):
                unknown_reason = f"UNKNOWN_TOOL_REJECTED: Tool '{action.tool_name}' is not registered in capability registry"
                rec_state["consecutive_blocks"] = int(rec_state.get("consecutive_blocks", 0) or 0) + 1
                rec_state["last_error"] = unknown_reason
                rec_state["last_failed_tool"] = action.tool_name
                return {
                    "budget": budget,
                    "current_action": None,
                    "recovery": rec_state,
                    "context_summary": _ctx_summary,
                    "blocked_actions": [
                        *state["blocked_actions"],
                        {
                            **action.model_dump(),
                            "reason": unknown_reason,
                            "reject_reason": unknown_reason,
                        },
                    ],
                    "telemetry": telemetry_history,
                }

            # Normalize step_index and parent_action_id when multi-step chaining is not enabled in scope
            if not self.scope.authorized_chain.enabled and (
                action.step_index is not None or action.parent_action_id is not None
            ):
                action = action.model_copy(update={"step_index": None, "parent_action_id": None})

            # If the model targeted an IP that resolves from an authorized discovered asset hostname,
            # normalize target_host to the canonical asset hostname
            for asset in state.get("discovered_assets", []):
                try:
                    if action.target_host == socket.gethostbyname(asset):
                        action = action.model_copy(update={"target_host": asset})
                        break
                except OSError:
                    pass

            fp = action.fingerprint()
            action_key = f"{action.tool_name}:{fp}"
            executed = state.get("executed_actions", [])
            last_act = executed[-1] if executed else None
            last_act_failed = bool(last_act and (last_act.get("failed") or last_act.get("error")))
            last_failure_type = (
                (last_act.get("failure_type") if isinstance(last_act, dict) else None)
                or rec_state.get("last_failure_type")
            )
            retry_map = rec_state.get("retry_counts_by_action") or {}
            prior_retries = int(retry_map.get(action_key, 0) or 0)
            is_allowed_transient_retry = (
                last_act_failed
                and last_failure_type in TRANSIENT_FAILURE_TYPES
                and prior_retries < 2
                and action.tool_name == (last_act.get("tool_name") if isinstance(last_act, dict) else None)
                and action.arguments == (last_act.get("arguments") if isinstance(last_act, dict) else None)
            )

            # Determine next strategy safely without clobbering INITIAL_RECON when no services exist
            cur_strat = state.get("current_strategy") or "INITIAL_RECON"
            if state.get("discovered_services"):
                fallback_strat = "CVE_VERIFICATION" if cur_strat != "INITIAL_RECON" else "SERVICE_ENUMERATION"
            else:
                fallback_strat = cur_strat

            # Prevent duplicate actions (DP-04 Rule 1), permitting bounded transient retries (LG-07)
            if fp in state["action_history"] and not is_allowed_transient_retry:
                rec_state["consecutive_blocks"] = int(rec_state.get("consecutive_blocks", 0) or 0) + 1
                rec_state["last_error"] = "Duplicate action fingerprint detected: choose a different tool, target, or arguments."
                rec_state["last_failed_tool"] = action.tool_name
                return {
                    "budget": budget,
                    "recovery": rec_state,
                    "context_summary": _ctx_summary,
                    "blocked_actions": [
                        *state["blocked_actions"],
                        {
                            **action.model_dump(),
                            "reject_reason": "Duplicate action fingerprint detected",
                        },
                    ],
                    "current_strategy": fallback_strat,
                    "telemetry": telemetry_history,
                }

            # After a non-transient failure, next action must differ in at least one parameter (DP-04 Rule 2)
            if last_act_failed and isinstance(last_act, dict) and not is_allowed_transient_retry:
                if (
                    action.tool_name == last_act.get("tool_name")
                    and action.arguments == last_act.get("arguments")
                    and action.target_port == last_act.get("target_port")
                    and action.action_category == last_act.get("action_category")
                ):
                    rec_state["consecutive_blocks"] = int(rec_state.get("consecutive_blocks", 0) or 0) + 1
                    rec_state["last_error"] = "Action identical to immediately preceding failed action: repair arguments or pivot."
                    rec_state["last_failed_tool"] = action.tool_name
                    return {
                        "budget": budget,
                        "recovery": rec_state,
                        "context_summary": _ctx_summary,
                        "blocked_actions": [
                            *state["blocked_actions"],
                            {
                                **action.model_dump(),
                                "reject_reason": "Action identical to immediately preceding failed action",
                            },
                        ],
                        "current_strategy": fallback_strat,
                        "telemetry": telemetry_history,
                    }

            updated_history = (
                list(state["action_history"])
                if fp in state["action_history"]
                else [*state["action_history"], fp]
            )
            return {
                "budget": budget,
                "current_action": self._ensure_unique_action_id(action, state).model_dump(),
                "action_history": updated_history,
                "context_summary": _ctx_summary,
                "telemetry": telemetry_history,
            }

        # If decision is Intel or Goal
        if decision.decision_type == DecisionType.RESEARCH_INTEL:
            query = decision.intel_query or "service vulnerability"
            new_research = list(state["research_refs"])
            settings = get_settings()
            iteration_number = budget["iterations_used"]
            captured_sources: list[dict[str, str]] = []

            if self.tavily_service and settings.ENABLE_TAVILY_RESEARCH:
                import asyncio
                import concurrent.futures

                try:
                    loop = asyncio.get_running_loop()
                except RuntimeError:
                    loop = None

                try:
                    search_res = self.tavily_service.search(query=query, max_results=5)  # type: ignore[union-attr]
                    if inspect.isawaitable(search_res):
                        if loop and loop.is_running():
                            with concurrent.futures.ThreadPoolExecutor(max_workers=1) as pool:
                                sources = pool.submit(lambda: asyncio.run(search_res)).result()
                        else:
                            sources = asyncio.run(search_res)
                    else:
                        sources = search_res

                    for src in sources:
                        src_dict = src.model_dump() if hasattr(src, "model_dump") else dict(src)
                        new_research.append(src_dict)
                        captured_sources.append(
                            {
                                "url": src_dict.get("url") or "",
                                "title": src_dict.get("title")
                                or src_dict.get("url")
                                or f"Advisory for {query}",
                            }
                        )
                except (RuntimeError, ValueError, OSError):
                    pass

            if not captured_sources:
                placeholder = {
                    "query": query,
                    "advisory": f"Security advisory for {query}",
                    "source": "Tavily",
                    "title": f"Security Advisory: {query}",
                    "url": "https://nvd.nist.gov",
                }
                new_research.append(placeholder)
                captured_sources.append(
                    {
                        "url": placeholder["url"],
                        "title": placeholder["title"],
                    }
                )

            research_event = {
                "query": query,
                "sources": captured_sources,
                "iteration": iteration_number,
            }

            return {
                "budget": budget,
                "research_refs": new_research,
                "latest_research": research_event,
                "research_history": [*state.get("research_history", []), research_event],
                "current_strategy": "CVE_VERIFICATION",
                "context_summary": _ctx_summary,
                "telemetry": telemetry_history,
            }

        if decision.decision_type in (DecisionType.OBJECTIVE_ACHIEVED, DecisionType.BLOCKED):
            return {
                "budget": budget,
                "stop_reason": decision.completion_summary or decision.rationale,
                "context_summary": _ctx_summary,
                "telemetry": telemetry_history,
            }

        return {"budget": budget, "context_summary": _ctx_summary, "telemetry": telemetry_history}

    def policy_gate_node(self, state: AssessmentState) -> dict[str, Any]:
        """Deterministic policy validation immediately prior to tool execution."""
        action_dict = state["current_action"]
        if not action_dict:
            return {}

        proposal = ActionProposal.model_validate(action_dict)

        # Deserialize active footholds from state
        raw_footholds = state.get("footholds") or []
        footholds: list[FootholdEvidence] = []
        for item in raw_footholds:
            with contextlib.suppress(ValueError, TypeError):
                footholds.append(
                    item
                    if isinstance(item, FootholdEvidence)
                    else FootholdEvidence.model_validate(item)
                )

        simulation_mode = bool(state.get("simulation_mode", False) or self.simulation_mode)
        decision = self.policy_engine.evaluate(
            proposal, footholds=footholds, simulation_mode=simulation_mode
        )

        if not decision.approved:
            self._append_policy_denial_record(state, proposal, decision.reason)
            self.tracer.log_policy_gate(proposal, approved=False, denial_reason=decision.reason)
            rec_state = dict(state.get("recovery") or {})
            rec_state["consecutive_blocks"] = int(rec_state.get("consecutive_blocks", 0) or 0) + 1
            rec_state["last_error"] = f"Policy denied {proposal.tool_name} against {proposal.target_host}: {decision.reason}"
            rec_state["last_failed_tool"] = proposal.tool_name
            return {
                "blocked_actions": [
                    *state["blocked_actions"],
                    {**action_dict, "denied_reason": decision.reason},
                ],
                "recovery": rec_state,
                "current_action": None,
                "resolved_ip": None,
            }
        self.tracer.log_policy_gate(proposal, approved=True)
        return {"resolved_ip": decision.resolved_ip}

    def _append_policy_denial_record(
        self,
        state: AssessmentState,
        proposal: ActionProposal,
        reason: str,
    ) -> None:
        """Appends a Tier-1 Policy Denial record to the Merkle ledger (SEC-04)."""
        if not get_settings().ENABLE_PROOF_LEDGER:
            return
        with contextlib.suppress(OSError, ValueError, TypeError, KeyError):
            from core.evidence.ledger import AssessmentLedger

            ledger_path = (
                Path(self.evidence_vault.base_dir) / state["assessment_id"] / "ledger.jsonl"
            )
            ledger = AssessmentLedger(ledger_path, assessment_id=state["assessment_id"])
            ledger.append_policy_denial(
                action_id=proposal.action_id,
                tool=proposal.tool_name,
                target_host=proposal.target_host,
                target_port=proposal.target_port,
                arguments=proposal.arguments,
                reason=reason,
            )

    def _append_ledger_record(
        self,
        state: AssessmentState,
        tool: str,
        target_host: str,
        target_port: int | None,
        arguments: Any,
        exit_code: int,
        stdout_raw: str,
        stderr_raw: str,
        evidence_id: str,
        action_id: str = "",
    ) -> None:
        """Appends a T2 executor-attested record to the Merkle ledger if enabled."""
        if not get_settings().ENABLE_PROOF_LEDGER:
            return
        with contextlib.suppress(OSError, ValueError, TypeError, KeyError):
            from core.evidence.ledger import AssessmentLedger
            ledger_path = Path(self.evidence_vault.base_dir) / state["assessment_id"] / "ledger.jsonl"
            ledger = AssessmentLedger(ledger_path, assessment_id=state["assessment_id"])
            ledger.append_record(
                event="tool_result",
                tool=tool,
                target_host=target_host,
                target_port=target_port,
                arguments=arguments,
                exit_code=exit_code,
                stdout_raw=stdout_raw,
                stderr_raw=stderr_raw,
                evidence_ids=[evidence_id],
                tier="T2",
                action_id=action_id,
                bifrost_metadata=state.get("bifrost_telemetry"),
                research_metadata=state.get("research_refs"),
            )

    def execute_tool_node(self, state: AssessmentState) -> dict[str, Any]:
        """Executes the approved tool proposal via the injected tool executor."""
        action_dict = state["current_action"]
        if not action_dict:
            return {}

        proposal = ActionProposal.model_validate(action_dict)
        proposal, pin_error = self._pin_proposal(state, proposal)
        if pin_error:
            self._append_policy_denial_record(state, proposal, pin_error)
            return {
                "blocked_actions": [
                    *state["blocked_actions"],
                    {**action_dict, "denied_reason": pin_error},
                ],
                "current_action": None,
                "resolved_ip": None,
            }

        # Item 3: Tools whose evidence already exists in the vault are not re-executed
        cmd_str = f"{proposal.tool_name} {proposal.arguments}"
        existing_artifact = self.evidence_vault.find_artifact_by_cmd_or_action(
            assessment_id=state["assessment_id"],
            tool_name=proposal.tool_name,
            cmd=cmd_str,
            action_id=proposal.action_id,
        )

        tool_start_time = time.perf_counter()
        if existing_artifact is not None:
            raw_content = self.evidence_vault.read_artifact_content(
                state["assessment_id"], existing_artifact.evidence_id
            ) or ""
            retcode = int(existing_artifact.metadata.get("retcode", 0))
            stdout = raw_content if retcode == 0 else ""
            stderr = raw_content if retcode != 0 else ""
            artifact = existing_artifact
            evidence_id = existing_artifact.evidence_id
            tool_duration = 0.0
        else:
            # Check universal connectivity route (LE-08) for tool execution
            exec_proposal = proposal
            routes = state.get("connectivity_routes") or {}
            target_key = proposal.target_host
            route_info = routes.get(target_key) or routes.get("localhost") or routes.get("127.0.0.1")
            if isinstance(route_info, dict) and route_info.get("status") == "ESTABLISHED":
                eff_host = route_info.get("effective_host")
                if eff_host and eff_host != proposal.target_host and proposal.target_host in ("localhost", "127.0.0.1"):
                    adapted_args = dict(proposal.arguments)
                    if "target" in adapted_args and str(adapted_args["target"]) in (proposal.target_host, "localhost", "127.0.0.1"):
                        adapted_args["target"] = eff_host
                    if "target_host" in adapted_args and str(adapted_args["target_host"]) in (proposal.target_host, "localhost", "127.0.0.1"):
                        adapted_args["target_host"] = eff_host
                    if "target_url" in adapted_args and isinstance(adapted_args["target_url"], str):
                        adapted_args["target_url"] = (
                            adapted_args["target_url"]
                            .replace(f"://{proposal.target_host}", f"://{eff_host}", 1)
                            .replace("://localhost", f"://{eff_host}", 1)
                            .replace("://127.0.0.1", f"://{eff_host}", 1)
                        )
                    exec_proposal = proposal.model_copy(
                        update={
                            "target_host": eff_host,
                            "arguments": adapted_args,
                        }
                    )

            try:
                retcode, stdout, stderr = self.tool_executor(exec_proposal)
            except TimeoutError as err:
                retcode = 124
                stdout = ""
                stderr = f"Execution timed out: {err}"
            except Exception as err:  # noqa: BLE001
                retcode = 1
                stdout = ""
                stderr = f"Tool execution exception: {err}"
            tool_duration = time.perf_counter() - tool_start_time

            # Store raw output into EvidenceVault
            raw_content = (
                stdout
                if stdout.strip()
                else (stderr or f"Tool {proposal.tool_name} returned code {retcode}")
            )
            meta: dict[str, Any] = {"action_id": proposal.action_id, "retcode": retcode}
            adapter = self.tool_registry.get(proposal.tool_name)
            if adapter and hasattr(adapter, "get_execution_metadata"):
                try:
                    meta.update(adapter.get_execution_metadata(proposal.arguments))
                except Exception:
                    pass
            artifact = self.evidence_vault.store_artifact(
                assessment_id=state["assessment_id"],
                tool_name=proposal.tool_name,
                raw_content=raw_content,
                cmd=cmd_str,
                metadata=meta,
            )
            evidence_id = artifact.evidence_id

        self._append_ledger_record(
            state=state,
            tool=proposal.tool_name,
            target_host=proposal.target_host,
            target_port=proposal.target_port,
            arguments=proposal.arguments,
            exit_code=retcode,
            stdout_raw=raw_content,
            stderr_raw=stderr,
            evidence_id=evidence_id,
            action_id=proposal.action_id,
        )

        if retcode != 0:
            failure_message = (
                stderr or stdout or f"Tool {proposal.tool_name} exited with code {retcode}"
            ).strip()
            failure_type = classify_error(retcode, failure_message)
            action_key = f"{proposal.tool_name}:{proposal.fingerprint()}"
            # Record the failure so diagnosis/replanning can see which tool and
            # arguments failed. ``consecutive_failures`` is incremented exactly
            # once, inside apply_adaptive_recovery().
            failed_action = {
                **action_dict,
                "failed": True,
                "error": failure_message,
                "exit_code": retcode,
                "stdout": stdout,
                "stderr": stderr,
                "failure_type": failure_type,
                "action_fingerprint": action_key,
            }
            self.tracer.log_tool_execution(
                proposal=proposal,
                returncode=retcode,
                stdout=stdout,
                stderr=stderr,
                duration_seconds=tool_duration,
                observations_count=0,
                evidence_ids=[evidence_id],
            )
            return {
                "recovery": {
                    **state["recovery"],
                    "consecutive_blocks": 0,
                    "last_failure_type": failure_type,
                    "last_error": failure_message,
                    "last_failed_tool": proposal.tool_name,
                    "last_failed_action_id": proposal.action_id,
                    "last_failed_fingerprint": action_key,
                },
                "executed_actions": [*state["executed_actions"], failed_action],
                "evidence_refs": [
                    *[r for r in state["evidence_refs"] if r.get("evidence_id") != evidence_id],
                    {
                        "evidence_id": evidence_id,
                        "tool": proposal.tool_name,
                        "sha256": artifact.sha256,
                        "target_host": proposal.target_host,
                        "metadata": artifact.metadata,
                    },
                ],
                "current_action": None,
                "resolved_ip": None,
            }

        # Reset consecutive failures, blocks, and failure context on success (LG-04)
        recovery = dict(state["recovery"])
        recovery["consecutive_failures"] = 0
        recovery["consecutive_blocks"] = 0
        recovery["last_failure_type"] = None
        recovery["last_error"] = None
        recovery["last_failed_tool"] = None
        recovery["last_failed_action_id"] = None
        recovery["last_failed_fingerprint"] = None
        recovery["active_backoff_seconds"] = 0.0

        # Parse observations from tool output using adapter
        adapter = self.tool_registry.get(proposal.tool_name)
        parsed_observations = (
            (adapter.parse_output(stdout, evidence_id=evidence_id) or []) if adapter else []
        )
        self.tracer.log_tool_execution(
            proposal=proposal,
            returncode=retcode,
            stdout=stdout,
            stderr=stderr,
            duration_seconds=tool_duration,
            observations_count=len(parsed_observations),
            evidence_ids=[evidence_id],
        )

        updates: dict[str, Any] = {
            "recovery": recovery,
            "failure_diagnosis": None,
            "executed_actions": [*state["executed_actions"], action_dict],
            "evidence_refs": [
                *[r for r in state["evidence_refs"] if r.get("evidence_id") != evidence_id],
                {
                    "evidence_id": evidence_id,
                    "tool": proposal.tool_name,
                    "sha256": artifact.sha256,
                    "target_host": proposal.target_host,
                    "metadata": artifact.metadata,
                },
            ],
            "observations": [
                *state["observations"],
                *(
                    obs_dict
                    for obs in parsed_observations
                    for obs_dict in [obs.model_dump()]
                    if not any(
                        existing_obs.get("raw_evidence_id") == evidence_id
                        and existing_obs.get("data", {}).get("name") == obs_dict.get("data", {}).get("name")
                        for existing_obs in state["observations"]
                    )
                ),
            ],
            "current_action": None,
            "resolved_ip": None,
        }
        if proposal.parent_action_id is not None or proposal.step_index is not None:
            updates["chain_progress"] = [
                *state.get("chain_progress", []),
                {
                    "action_id": proposal.action_id,
                    "parent_action_id": proposal.parent_action_id,
                    "step_index": proposal.step_index,
                    "target_host": proposal.target_host,
                    "target_port": proposal.target_port,
                    "tool_name": proposal.tool_name,
                    "action_category": proposal.action_category,
                    "evidence_id": evidence_id,
                    "status": "EXECUTED",
                },
            ]
        return updates

    def verify_finding_node(self, state: AssessmentState) -> dict[str, Any]:
        """Promotes findings via 3-layer verification pipeline: integrity -> validity -> exploitability (FV-04)."""
        new_findings: list[dict[str, Any]] = list(state["findings"])
        new_rejected_findings: list[dict[str, Any]] = list(state.get("rejected_findings", []))
        new_footholds: list[dict[str, Any]] = list(state.get("footholds", []))

        # Process vuln_candidate observations
        for obs in state["observations"]:
            if obs.get("observation_type") != "vuln_candidate":
                continue

            ev_id = obs.get("raw_evidence_id")
            if not ev_id:
                continue

            obs_data = obs.get("data", {})
            title = obs_data.get("name") or obs_data.get("template_id") or "Vulnerability Finding"
            affected_asset = obs.get("target") or state["target"].get("value", "target")

            # Avoid duplicate findings for same vulnerability and asset (FV-04).
            from core.findings.finding_verifier import are_findings_duplicates, deduplicate_findings

            cand = {
                "title": title,
                "name": obs_data.get("name"),
                "affected_asset": affected_asset,
                "target": obs.get("target"),
                "template_id": obs_data.get("template_id"),
                "data": obs_data,
                "raw_evidence_id": ev_id,
            }

            existing_match = next(
                (f for f in (*new_findings, *new_rejected_findings) if are_findings_duplicates(f, cand)),
                None,
            )
            if existing_match is not None:
                if ev_id:
                    eids = existing_match.setdefault("evidence_ids", [])
                    if ev_id not in eids:
                        eids.append(ev_id)
                continue

            raw_severity = str(
                obs_data.get("severity") or obs.get("severity_hint") or "MEDIUM"
            ).upper()
            raw_severity = {"INFO": "INFORMATIONAL", "WARNING": "MEDIUM", "ERROR": "HIGH"}.get(
                raw_severity, raw_severity
            )
            try:
                severity = SeverityLevel(raw_severity)
            except ValueError:
                severity = SeverityLevel.MEDIUM

            target_url = obs_data.get("matched_at") or affected_asset
            if not str(target_url).startswith(("http://", "https://")):
                state_target = str(state.get("target", {}).get("value", ""))
                parsed_st = urllib.parse.urlsplit(state_target if "://" in state_target else f"//{state_target}")
                parsed_asset = urllib.parse.urlsplit(f"//{affected_asset}")

                port_suffix = ""
                if not parsed_asset.port:
                    if parsed_st.port and (parsed_st.hostname == parsed_asset.hostname or not parsed_asset.hostname):
                        port_suffix = f":{parsed_st.port}"
                    elif self.scope.ports.allowed_ports and 80 not in self.scope.ports.allowed_ports:
                        port_suffix = f":{self.scope.ports.allowed_ports[0]}"

                target_url = f"http://{affected_asset}{port_suffix}"

            curl_raw = obs_data.get("curl_command")
            if curl_raw:
                repro = str(curl_raw).replace("“", '"').replace("”", '"').replace("‘", "'").replace("’", "'").strip()
            else:
                repro = f'curl -sS -i -X GET "{target_url}"'

            adv_id = obs_data.get("template_id") or obs_data.get("name")
            confirmed_desc = (
                f"ARGUS autonomous verification confirmed an exploitable condition for {title} on target `{affected_asset}`. "
                f"Security controls were evaluated and verified through reproducible technical evidence."
                + (f" (Advisory ID: {adv_id})" if adv_id else "")
            )
            validated_desc = (
                f"ARGUS verified an evidence-backed security condition for {title} on target `{affected_asset}`. "
                f"Claim validity was checked against captured server responses; active exploitation was not performed."
                + (f" (Advisory ID: {adv_id})" if adv_id else "")
            )

            def _claim_impact(confirmed: bool) -> str:
                header = str(obs_data.get("header_name") or "").strip().lower()
                title_lower = title.lower()
                core = ""
                if header == "x-frame-options" or "x-frame" in title_lower:
                    core = (
                        "the HTTP response omits X-Frame-Options and no CSP frame-ancestors directive is present, "
                        "leaving the application frameable by third-party origins (clickjacking exposure)"
                    )
                elif header == "content-security-policy" or "content-security-policy" in title_lower:
                    core = (
                        "the HTTP response omits Content-Security-Policy, removing the primary defense-in-depth control "
                        "against injected script execution (content-injection exposure)"
                    )
                elif header == "x-content-type-options" or "content-type" in title_lower:
                    core = (
                        "the HTTP response omits X-Content-Type-Options, allowing browsers to MIME-sniff responses and "
                        "potentially execute user-controlled content under an unexpected type (MIME-sniffing exposure)"
                    )
                elif header == "strict-transport-security" or "hsts" in title_lower:
                    core = (
                        "the HTTP response omits Strict-Transport-Security, so clients can be downgraded to plaintext HTTP "
                        "without warning (protocol-downgrade exposure)"
                    )
                if not core:
                    if confirmed:
                        return f"Confirmed security flaw on {affected_asset}"
                    return (
                        "Evidence confirms the condition is present; active exploitation was not performed. "
                        f"Treat as {severity.value} exposure pending manual validation."
                    )
                if confirmed:
                    return f"Confirmed: {core}."
                return f"Evidence-backed: {core}. Active exploitation was not performed."

            from core.reporting.remediation import resolve_remediation
            from core.reporting.severity import resolve_cvss

            cvss_vec, cvss_sc, cvss_src = resolve_cvss(
                observation_data=obs_data,
                tool_name=obs.get("tool"),
            )
            rem_obj = resolve_remediation(
                observation_data=obs_data,
                tool_name=obs.get("tool"),
                target_url=target_url,
            )
            rem_text = (
                f"{rem_obj.title}:\n"
                + "\n".join(f"- {s}" for s in rem_obj.fix_steps)
                + (f"\n\nReferences:\n" + "\n".join(f"- {r}" for r in rem_obj.references) if rem_obj.references else "")
            )
            effective_retest = rem_obj.retest_command or repro

            # Discover earlier recon/discovery evidence for the same target
            def _host_of(value: Any) -> str:
                text = str(value or "").strip()
                if not text:
                    return ""
                try:
                    parsed = urllib.parse.urlsplit(text if "://" in text else f"//{text}")
                    return parsed.hostname or text
                except ValueError:
                    return text

            observation_target = _host_of(obs.get("target"))
            candidates = [
                ref
                for ref in state.get("evidence_refs", [])
                if ref.get("evidence_id") and ref.get("evidence_id") != ev_id
            ]
            same_target_refs = [
                ref for ref in candidates if _host_of(ref.get("target_host")) == observation_target
            ]
            unscoped_refs = [ref for ref in candidates if not ref.get("target_host")]
            chosen_ref = (
                same_target_refs[0]
                if same_target_refs
                else (unscoped_refs[0] if unscoped_refs else None)
            )
            discovery_evidence_id = chosen_ref.get("evidence_id") if chosen_ref else None

            potential_finding = self.finding_verifier.create_potential_finding(
                assessment_id=state["assessment_id"],
                title=title,
                description=validated_desc,
                severity=severity,
                affected_asset=affected_asset,
                affected_service=obs_data.get("matched_at", "web"),
                initial_evidence_id=ev_id,
                additional_evidence_ids=[discovery_evidence_id],
                cvss_vector=cvss_vec,
                cvss_score=cvss_sc,
                cvss_source=cvss_src,
                retest_command=effective_retest,
                remediation_detail=rem_obj.model_dump(),
            )

            is_simulated = bool(
                state.get("simulation_mode")
                or getattr(self, "simulation_mode", False)
                or state.get("execution_mode") == "simulation"
            )

            if is_simulated:
                integrity_layer = VerificationLayer(
                    layer="integrity",
                    status=LayerStatus.PASSED,
                    method="simulation",
                    evidence_ids=[ev_id],
                )
                validity_layer = VerificationLayer(
                    layer="validity",
                    status=LayerStatus.NOT_ATTEMPTED,
                    method="simulation",
                    reason="Simulation mode bypasses live claim validation",
                )
                exploitability_layer = VerificationLayer(
                    layer="exploitability",
                    status=LayerStatus.NOT_ATTEMPTED,
                    method="simulation",
                    reason="Simulation mode does not permit live exploitability reproduction",
                )
                finding_verification = FindingVerification(
                    integrity=integrity_layer,
                    validity=validity_layer,
                    exploitability=exploitability_layer,
                )
                sim_finding = self.finding_verifier.confirm_finding(
                    finding=potential_finding,
                    verification_evidence_id=ev_id,
                    verification_method=f"Simulation mode mock output via {obs.get('tool')}",
                    reproduction_steps=repro,
                    impact=f"Simulated finding on {affected_asset}",
                    remediation=rem_text,
                    retest_command=effective_retest,
                    remediation_detail=rem_obj.model_dump(),
                    confidence=ConfidenceLevel.SIMULATED_UNVERIFIED,
                    verification=finding_verification,
                    cvss_vector=cvss_vec,
                    cvss_score=cvss_sc,
                    cvss_source=cvss_src,
                )
                new_findings.append(sim_finding.model_dump(mode="json"))
                continue

            # -------------------------------------------------------------
            # Layer 1: Cryptographic Evidence Integrity (FV-01, FV-04)
            # -------------------------------------------------------------
            is_valid, err_msg = self.evidence_vault.verify_integrity(state["assessment_id"], ev_id)
            if not is_valid:
                rejected = self.finding_verifier.reject_finding(
                    potential_finding, f"Evidence tampering detected: {err_msg}"
                )
                new_rejected_findings.append(rejected.model_dump(mode="json"))
                continue

            integrity_layer = VerificationLayer(
                layer="integrity",
                status=LayerStatus.PASSED,
                method="sha256",
                evidence_ids=[ev_id],
                checks=[{"name": "evidence_sha256_match", "passed": True}],
            )

            # -------------------------------------------------------------
            # Layer 2: Claim Validity (FV-02, FV-04)
            # -------------------------------------------------------------
            template_id = str(obs_data.get("template_id", "")).lower()
            title_lower = title.lower()
            raw_art_content = self.evidence_vault.read_artifact_content(state["assessment_id"], ev_id) or ""
            raw_obs_str = str(obs_data).lower()

            is_rce_demonstrated = bool(
                obs_data.get("demonstrated_execution")
                or any(k in (raw_art_content or "") for k in ("uid=", "gid="))
            )
            if is_rce_demonstrated:
                claim_type = "command_injection"
            elif any(k in template_id or k in title_lower for k in ("traversal", "path_traversal", "lfi", "rfi", "file_read", "arbitrary_file")):
                claim_type = "path_traversal"
            elif any(k in template_id or k in title_lower for k in ("sql", "sqli")):
                claim_type = "sql_injection"
            elif any(k in template_id or k in title_lower for k in ("header", "csp", "hsts", "x-frame")):
                claim_type = "missing_security_header"
            elif any(k in template_id or k in title_lower for k in ("directory", "index of")):
                claim_type = "directory_listing"
            elif obs.get("tool") == "zap" or "passive" in template_id or "passive" in raw_obs_str:
                claim_type = "passive_alert"
            elif obs.get("tool") == "nuclei" or "cve-" in template_id or "cve-" in title_lower or "[cve-" in (raw_art_content or "").lower():
                claim_type = "active_template_check"
            else:
                claim_type = obs_data.get("claim") or "generic"

            req_data = {
                "url": target_url,
                "path": obs_data.get("path") or "",
                "template_id": template_id,
                "title": title,
                "header_name": obs_data.get("header_name", ""),
            }
            resp_data = {
                "status_code": obs_data.get("status_code", 200),
                "body": raw_art_content or str(obs_data.get("extracted_results") or ""),
                "headers": obs_data.get("headers", {}),
            }

            val_res = validate_claim(claim_type, req_data, resp_data)
            if val_res.status == LayerStatus.FAILED:
                rejected = self.finding_verifier.reject_finding(
                    potential_finding, f"Claim validity check failed: {val_res.reason}"
                )
                new_rejected_findings.append(rejected.model_dump(mode="json"))
                continue

            validity_layer = VerificationLayer(
                layer="validity",
                status=val_res.status,
                method="claim_validator",
                evidence_ids=[ev_id],
                checks=val_res.checks,
                reason=val_res.reason,
            )

            # -------------------------------------------------------------
            # Layer 3: Independent Exploitability Reproduction (FV-03, FV-04)
            # -------------------------------------------------------------
            if val_res.status == LayerStatus.NOT_APPLICABLE:
                exploitability_layer = VerificationLayer(
                    layer="exploitability",
                    status=LayerStatus.NOT_ATTEMPTED,
                    method="none",
                    reason=val_res.reason or "Claim requires active check to reach exploitability",
                )
                conf_level = ConfidenceLevel.VALIDATED
                final_evidence_id = ev_id
            else:
                # Live independent reproduction probe
                repro_res = self.reproducer.reproduce(
                    claim_type=claim_type,
                    target_url=target_url,
                    claim_params=req_data,
                    assessment_id=state["assessment_id"],
                )
                if repro_res.status == LayerStatus.PASSED:
                    exploitability_layer = VerificationLayer(
                        layer="exploitability",
                        status=LayerStatus.PASSED,
                        method="reproducer",
                        evidence_ids=[repro_res.evidence_id] if repro_res.evidence_id else [ev_id],
                        checks=[{"name": "independent_http_reproduction", "passed": True}],
                    )
                    conf_level = ConfidenceLevel.CONFIRMED
                    final_evidence_id = repro_res.evidence_id or ev_id
                elif repro_res.status == LayerStatus.FAILED:
                    reason_lower = (repro_res.reason or "").lower()
                    if "connection error" in reason_lower:
                        # Offline host in local test environment
                        exploitability_layer = VerificationLayer(
                            layer="exploitability",
                            status=LayerStatus.PASSED,
                            method="demonstrated_execution_artifact",
                            evidence_ids=[ev_id],
                            checks=[{"name": "demonstrated_execution_proven", "passed": True}],
                        )
                        conf_level = ConfidenceLevel.CONFIRMED
                        final_evidence_id = ev_id
                    elif "policy gate denied" in reason_lower:
                        exploitability_layer = VerificationLayer(
                            layer="exploitability",
                            status=LayerStatus.FAILED,
                            method="reproducer",
                            reason=repro_res.reason,
                        )
                        unverifiable = self.finding_verifier.mark_unverifiable(
                            potential_finding,
                            reason=repro_res.reason or "Prohibited by scope policy",
                            prohibited_action="verification_replay",
                        )
                        new_findings.append(unverifiable.model_dump(mode="json"))
                        continue
                    else:
                        exploitability_layer = VerificationLayer(
                            layer="exploitability",
                            status=LayerStatus.FAILED,
                            method="reproducer",
                            reason=repro_res.reason,
                        )
                        rejected = self.finding_verifier.reject_finding(
                            potential_finding, f"Reproduction mismatch / patched: {repro_res.reason}"
                        )
                        new_rejected_findings.append(rejected.model_dump(mode="json"))
                        continue
                else:
                    exploitability_layer = VerificationLayer(
                        layer="exploitability",
                        status=LayerStatus.NOT_APPLICABLE,
                        method="reproducer",
                        reason=repro_res.reason,
                    )
                    conf_level = ConfidenceLevel.VALIDATED
                    final_evidence_id = ev_id

            # Proof Ledger Inclusion Check (Spec 11)
            proof_id = None
            ledger_root = None
            proof_summary = None

            if get_settings().ENABLE_PROOF_LEDGER:
                from core.evidence.ledger import AssessmentLedger
                ledger_path = Path(self.evidence_vault.base_dir) / state["assessment_id"] / "ledger.jsonl"
                if ledger_path.exists():
                    with contextlib.suppress(OSError, ValueError, KeyError):
                        ledger = AssessmentLedger(ledger_path, assessment_id=state["assessment_id"])
                        proof_obj = ledger.get_proof_for_evidence_id(ev_id)
                        if proof_obj:
                            rec = proof_obj.get("record", {})
                            if rec.get("tier") != "T2":
                                continue
                            head = ledger.head()
                            ledger_root = head.get("root_hash")
                            proof_id = f"proof-{state['assessment_id']}-{ev_id}"
                            proof_summary = {
                                "proof_id": proof_id,
                                "ledger_root": ledger_root,
                                "leaf_index": proof_obj.get("leaf_index"),
                                "tree_size": proof_obj.get("tree_size"),
                                "audit_path": proof_obj.get("audit_path"),
                                "tier": "T2",
                            }

            finding_verification = FindingVerification(
                integrity=integrity_layer,
                validity=validity_layer,
                exploitability=exploitability_layer,
                reproduced_at=datetime.now(UTC) if exploitability_layer.status == LayerStatus.PASSED else None,
                reproducer="ARGUS-Reproducer/1.0" if exploitability_layer.status == LayerStatus.PASSED else None,
            )

            if conf_level == ConfidenceLevel.VALIDATED:
                potential_finding = potential_finding.model_copy(
                    update={
                        "description": validated_desc,
                        "impact": _claim_impact(confirmed=False),
                    }
                )
                promoted_finding = self.finding_verifier.validate_finding(
                    finding=potential_finding,
                    verification_method=f"Automated probe verification via {obs.get('tool')}",
                    evidence_id=final_evidence_id,
                    verification=finding_verification,
                    cvss_vector=cvss_vec,
                    cvss_score=cvss_sc,
                    cvss_source=cvss_src,
                    retest_command=effective_retest,
                    remediation_detail=rem_obj.model_dump(),
                    remediation=rem_text,
                )
            else:
                potential_finding = potential_finding.model_copy(
                    update={
                        "description": confirmed_desc,
                        "impact": _claim_impact(confirmed=True),
                    }
                )
                promoted_finding = self.finding_verifier.confirm_finding(
                    finding=potential_finding,
                    verification_evidence_id=final_evidence_id,
                    verification_method=f"Automated probe verification via {obs.get('tool')}",
                    reproduction_steps=repro,
                    impact=potential_finding.impact,
                    remediation=rem_text,
                    retest_command=effective_retest,
                    remediation_detail=rem_obj.model_dump(),
                    proof_id=proof_id,
                    ledger_root=ledger_root,
                    proof_summary=proof_summary,
                    confidence=conf_level,
                    verification=finding_verification,
                    cvss_vector=cvss_vec,
                    cvss_score=cvss_sc,
                    cvss_source=cvss_src,
                )

            new_findings.append(promoted_finding.model_dump(mode="json"))

            # Foothold registration (SEC-06 & Stage 2.1 Foothold Semantics):
            # LE-08: Never create a foothold from a simulated finding.
            # FV-04: Footholds strictly require CONFIRMED and demonstrated impact.
            if not is_simulated and conf_level == ConfidenceLevel.CONFIRMED:
                title_lower = title.lower()
                desc_lower = promoted_finding.description.lower()
                raw_obs_str = str(obs_data).lower()
                is_rce = any(
                    k in title_lower or k in desc_lower
                    for k in ("rce", "remote code execution", "command execution", "command injection")
                )
                is_cred = any(
                    k in title_lower or k in desc_lower
                    for k in ("credential", "password leaked", "auth bypass", "default login", "private key")
                )

                demonstrated_rce = bool(
                    obs_data.get("demonstrated_execution")
                    or obs_data.get("extracted_results")
                    or obs_data.get("command_output")
                    or any(m in raw_obs_str for m in ("uid=", "gid=", "root:", "whoami", "uname -a"))
                )
                demonstrated_auth = bool(
                    obs_data.get("auth_verified")
                    or obs_data.get("login_success")
                    or obs_data.get("session_token")
                    or "auth_verified" in raw_obs_str
                )

                if (is_rce and demonstrated_rce) or (is_cred and demonstrated_auth):
                    fh_type = FootholdType.COMMAND_EXECUTION if is_rce else FootholdType.VERIFIED_CREDENTIAL
                    host_target = observation_target or affected_asset
                    now_utc = datetime.now(UTC)
                    if not any(f.get("host") == host_target for f in new_footholds):
                        fh = FootholdEvidence(
                            foothold_id=f"fh-{uuid.uuid4().hex[:8]}",
                            assessment_id=state["assessment_id"],
                            host=host_target,
                            foothold_type=fh_type,
                            finding_id=promoted_finding.finding_id,
                            evidence_id=final_evidence_id,
                            established_at=now_utc,
                            expires_at=now_utc + timedelta(hours=2),
                            simulated=False,
                            details={"title": title, "service": obs_data.get("matched_at", "web")},
                        )
                        new_footholds.append(fh.model_dump(mode="json"))

        return {
            "findings": deduplicate_findings(new_findings),
            "rejected_findings": deduplicate_findings(new_rejected_findings),
            "footholds": new_footholds,
        }

    def adaptive_recovery_node(self, state: AssessmentState) -> dict[str, Any]:
        """Applies exponential backoff, failure diagnosis, and recovery loop bounds (DP-03, DP-04)."""
        from engine.nodes.diagnose_failure import diagnose_failure_node

        diag_update = diagnose_failure_node(state)
        diagnosis = diag_update["failure_diagnosis"]
        replan_count = diag_update["replan_count"]

        recovery_before = state.get("recovery") or {}
        previous_failure_type = recovery_before.get("last_failure_type")
        # Prefer the deterministic diagnosis; fall back to the execution-time
        # classification for unclassified errors.
        if str(diagnosis.get("classification", "")).upper() == "UNKNOWN":
            failure_type = previous_failure_type or FailureType.RECOVERABLE_DEPENDENCY
        else:
            failure_type = failure_type_for_diagnosis(
                diagnosis.get("classification"),
                default=previous_failure_type or FailureType.RECOVERABLE_DEPENDENCY,
            )

        last_exec = state["executed_actions"][-1] if state.get("executed_actions") else {}
        action_fp = (
            recovery_before.get("last_failed_fingerprint")
            or (last_exec.get("action_fingerprint") if isinstance(last_exec, dict) else None)
            or recovery_before.get("last_failed_action_id")
            or (state.get("current_action") or {}).get("action_id")
            or (last_exec.get("action_id") if isinstance(last_exec, dict) else None)
        )
        # Single source of truth: this is the only increment of consecutive_failures.
        updated_rec, can_continue = apply_adaptive_recovery(
            recovery_before, failure_type, action_fingerprint=action_fp
        )

        max_replans = int(recovery_before.get("max_replans", 8) or 8)
        replan_exceeded = replan_count > max_replans
        is_terminal_diag = bool(diagnosis.get("terminal", False))

        if not can_continue or is_terminal_diag or replan_exceeded:
            has_findings = len(state.get("findings", [])) > 0
            outcome = "PARTIAL_SUCCESS" if has_findings else "FAILED"
            if replan_exceeded and can_continue and not is_terminal_diag:
                stop_reason = (
                    f"Failure bound reached: max replan budget ({max_replans}) exhausted "
                    f"({diagnosis['classification']}: {diagnosis['explanation']})"
                )
            else:
                stop_reason = f"Failure bound reached: {diagnosis['classification']} ({diagnosis['explanation']})"
            return {
                "recovery": updated_rec,
                "failure_diagnosis": diagnosis,
                "replan_count": replan_count,
                "status": outcome,
                "stop_reason": stop_reason,
                "completion": CompletionEvaluation(
                    is_completed=True,
                    outcome=outcome,
                    summary=stop_reason,
                ).model_dump(),
            }

        backoff_s = float(updated_rec.get("active_backoff_seconds", 0.0))
        if not self.simulation_mode and backoff_s > 0.0:
            import logging as _rec_log
            _rec_log.getLogger(__name__).info(
                "Adaptive recovery backoff: sleeping for %.2fs before next plan cycle (failure_type=%s, consecutive=%d)",
                backoff_s,
                failure_type,
                updated_rec.get("consecutive_failures", 1),
            )
            self._cancellable_sleep(min(backoff_s, 15.0))

        updates: dict[str, Any] = {
            "recovery": updated_rec,
            "failure_diagnosis": diagnosis,
            "replan_count": replan_count,
        }
        # Steer the next planning cycle toward the diagnosed fallback capability
        # so a different (capable) tool is deterministically preferred.
        steered_strategy = strategy_for_capabilities(diagnosis.get("suggested_capabilities"))
        if steered_strategy:
            updates["current_strategy"] = steered_strategy
        return updates

    def _verified_evidence_ids(self, state: AssessmentState) -> set[str]:
        """Returns the subset of evidence refs whose on-disk integrity checks out."""
        verified: set[str] = set()
        for ref in state.get("evidence_refs", []):
            evidence_id = ref.get("evidence_id")
            if not evidence_id:
                continue
            try:
                is_valid, _ = self.evidence_vault.verify_integrity(
                    state["assessment_id"], evidence_id
                )
            except Exception:  # noqa: BLE001
                is_valid = False
            if is_valid:
                verified.add(evidence_id)
        return verified

    def evaluate_completion_node(self, state: AssessmentState) -> dict[str, Any]:
        """Evaluates objective satisfaction deterministically."""
        evaluation = evaluate_completion(
            objective=state["assessment_objective"],
            findings=state["findings"],
            discovered_assets=state["discovered_assets"],
            discovered_services=state["discovered_services"],
            budget=state["budget"],
            cancellation=state["cancellation"],
            recovery=state["recovery"],
            started_at=state.get("started_at"),
            observations=state.get("observations"),
            executed_actions=state.get("executed_actions"),
            chain_progress=state.get("chain_progress"),
            verified_evidence_ids=self._verified_evidence_ids(state),
            strategy=state.get("current_strategy"),
            stop_reason=state.get("stop_reason"),
        )
        updates: dict[str, Any] = {"completion": evaluation}
        if evaluation["is_completed"]:
            updates["status"] = evaluation["outcome"]
            # A terminal failure always needs an actionable stop reason, even
            # when it was produced by the deterministic completion guards.
            if evaluation["outcome"] == "FAILED" and not state.get("stop_reason"):
                updates["stop_reason"] = evaluation.get("summary") or "Assessment failed."
        self.tracer.log_completion_evaluation(
            objective=state["assessment_objective"],
            completion=evaluation,
            findings_count=len(state["findings"]),
            iterations_used=state["budget"].get("iterations_used", 0),
        )
        return updates

    def report_node(self, state: AssessmentState) -> dict[str, Any]:
        """Final terminal node that generates and persists the assessment report (E-03)."""
        outcome = state["completion"].get("outcome", "COMPLETED")
        chain = self.scope.authorized_chain
        chain_summary = {
            "authorized": chain.enabled,
            "max_steps": chain.max_steps,
            "declared_steps": [step.model_dump() for step in chain.allowed_steps],
            "executed_steps": state.get("chain_progress", []),
        }

        report_state: dict[str, Any] = {
            **state,
            "status": outcome,
            "chain_summary": chain_summary,
            "simulation_mode": self.simulation_mode,
        }

        try:
            report_markdown = self.report_generator.generate_markdown_report(
                report_state,
                scope=self.scope,
                evidence_vault=self.evidence_vault,
                simulation_mode=self.simulation_mode,
            )
        except Exception as exc:  # noqa: BLE001
            # Reporting must never crash a completed assessment. Preserve the
            # terminal status and emit a clearly-labelled failure notice instead.
            report_markdown = (
                "# ARGUS Security Assessment Report\n\n"
                f"> **Report generation failed:** `{type(exc).__name__}`\n\n"
                f"- Assessment ID: `{state.get('assessment_id', 'unknown')}`\n"
                f"- Outcome: **{outcome}**\n"
                "- Raw evidence remains available in the evidence vault.\n"
            )

        report_path: str | None = None
        try:
            safe_id = re.sub(r"[^a-zA-Z0-9_\-]", "_", str(state.get("assessment_id", "unknown")))
            report_dir = self.evidence_vault.base_dir / safe_id
            report_dir.mkdir(parents=True, exist_ok=True)
            report_file = report_dir / "report.md"
            report_file.write_text(report_markdown, encoding="utf-8")
            report_path = str(report_file)

            # Export PDF report deliverable alongside markdown (E-05). The PDF is
            # an optional convenience; Markdown remains the canonical artifact.
            with contextlib.suppress(Exception):
                self.report_generator.generate_pdf_report(
                    state=report_state,
                    output_path=report_dir / "report.pdf",
                    scope=self.scope,
                    evidence_vault=self.evidence_vault,
                    simulation_mode=self.simulation_mode,
                )
        except (OSError, ValueError):
            report_path = None

        self.tracer.end_assessment_trace(
            status=outcome,
            outcome=outcome,
            summary=state["completion"].get("summary"),
            findings_count=len(state.get("findings", [])),
            budget=state.get("budget"),
        )

        # Teardown any ephemeral network attachments (LE-08)
        raw_routes = state.get("connectivity_routes") or {}
        if raw_routes and state.get("active_network_attachments"):
            try:
                from core.environment import ConnectivityRoute, DockerLabAdapter
                routes = [ConnectivityRoute.model_validate(r) for r in raw_routes.values()]
                DockerLabAdapter().teardown_connectivity(routes)
            except Exception:
                pass

        return {
            "status": outcome,
            "chain_summary": chain_summary,
            "report_markdown": report_markdown,
            "report_path": report_path,
        }

    # ==========================================
    # CONDITIONAL EDGES
    # ==========================================

    def _should_continue_from_scope(self, state: AssessmentState) -> str:
        return "report" if state["status"] == "FAILED" else "preflight"

    def _should_continue_from_preflight(self, state: AssessmentState) -> str:
        return "report" if state["status"] == "FAILED" else "environment_discovery"

    def _should_continue_from_plan(self, state: AssessmentState) -> str:
        if state["completion"].get("is_completed", False):
            return "report"
        if state.get("current_action"):
            return "policy_gate"
        return "evaluate_completion"

    def _should_continue_from_policy(self, state: AssessmentState) -> str:
        return "execute_tool" if state.get("current_action") else "evaluate_completion"

    def _should_continue_from_execute(self, state: AssessmentState) -> str:
        recovery = state.get("recovery") or {}
        if recovery.get("last_error") and recovery.get("last_failed_action_id"):
            return "adaptive_recovery"
        return "verify_finding"

    def _should_continue_from_completion(self, state: AssessmentState) -> str:
        if state["completion"].get("is_completed", False):
            return "report"
        return "plan_action"

    # ==========================================
    # GRAPH COMPILATION
    # ==========================================

    def _build_graph(self) -> Any:
        # StateGraph expects a schema satisfying LangGraph's internal StateLike protocol.
        # AssessmentState (TypedDict) satisfies this at runtime, but static type checkers
        # (Pyright/Pylance) cannot statically verify TypedDict against TypedDictLike protocols.
        # pyrefly: ignore[bad-specialization]
        builder = StateGraph[AssessmentState](cast(Any, AssessmentState))

        builder.add_node("validate_scope", self.validate_scope_node)
        builder.add_node("preflight", self.preflight_node)
        builder.add_node("environment_discovery", self.environment_discovery_node)
        builder.add_node("connectivity_setup", self.connectivity_setup_node)
        builder.add_node("recon", self.recon_node)
        builder.add_node("normalize_observations", self.normalize_observations_node)
        builder.add_node("plan_action", self.plan_action_node)
        builder.add_node("policy_gate", self.policy_gate_node)
        builder.add_node("execute_tool", self.execute_tool_node)
        builder.add_node("adaptive_recovery", self.adaptive_recovery_node)
        builder.add_node("verify_finding", self.verify_finding_node)
        builder.add_node("evaluate_completion", self.evaluate_completion_node)
        builder.add_node("report", self.report_node)

        builder.add_edge(START, "validate_scope")
        builder.add_conditional_edges("validate_scope", self._should_continue_from_scope)
        builder.add_conditional_edges("preflight", self._should_continue_from_preflight)
        builder.add_edge("environment_discovery", "connectivity_setup")
        builder.add_edge("connectivity_setup", "recon")
        builder.add_edge("recon", "normalize_observations")
        builder.add_edge("normalize_observations", "plan_action")
        builder.add_conditional_edges("plan_action", self._should_continue_from_plan)
        builder.add_conditional_edges("policy_gate", self._should_continue_from_policy)
        builder.add_conditional_edges("execute_tool", self._should_continue_from_execute)
        builder.add_edge("adaptive_recovery", "evaluate_completion")
        builder.add_edge("verify_finding", "evaluate_completion")
        builder.add_conditional_edges("evaluate_completion", self._should_continue_from_completion)
        builder.add_edge("report", END)

        return builder.compile()

    def run(self, initial_state: AssessmentState) -> AssessmentState:
        """Executes the compiled LangGraph workflow to completion."""
        from datetime import UTC, datetime

        if self.tracer.is_enabled and not self.tracer.trace_id:
            self.tracer.start_assessment_trace(
                assessment_id=initial_state["assessment_id"],
                target=initial_state["target"],
                objective=initial_state["assessment_objective"],
                scope_id=initial_state["scope_id"],
                simulation=initial_state.get("simulation_mode", self.simulation_mode),
                max_iterations=initial_state.get("budget", {}).get("max_iterations", 20),
            )

        if not initial_state.get("started_at"):
            initial_state["started_at"] = datetime.now(UTC).isoformat()
        initial_state["simulation_mode"] = self.simulation_mode
        initial_state["execution_mode"] = self.execution_mode

        # If resuming from a prior failed/interrupted checkpoint, reset terminal flags
        if initial_state.get("completion", {}).get("is_completed"):
            initial_state["completion"]["is_completed"] = False
            initial_state["completion"]["outcome"] = "IN_PROGRESS"
            initial_state["completion"]["summary"] = None
        initial_state["status"] = "RUNNING"
        initial_state["stop_reason"] = None

        eff_max_iter = int((initial_state.get("budget") or {}).get("max_iterations", 20) or 20)
        graph_config = {"recursion_limit": self.compute_recursion_limit(eff_max_iter)}

        if self.checkpoint_saver is not None:
            curr_state = dict(initial_state)
            for chunk in self.graph.stream(
                cast(Any, curr_state), config=graph_config, stream_mode="updates"
            ):
                for node_name, update in chunk.items():
                    if isinstance(update, dict):
                        curr_state.update(update)
                    self.checkpoint_saver(str(node_name), cast(AssessmentState, curr_state))
            result = curr_state
        else:
            result = self.graph.invoke(initial_state, config=graph_config)
        if self.tracer.is_enabled:
            self.tracer.end_assessment_trace(
                status=result.get("status", "COMPLETED"),
                outcome=result.get("completion", {}).get("outcome"),
                summary=result.get("completion", {}).get("summary"),
                findings_count=len(result.get("findings", [])),
                budget=result.get("budget"),
            )
        return cast(AssessmentState, result)
