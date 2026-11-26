"""Background assessment worker and live event publisher (Spec 06).

The worker consumes the compiled LangGraph state machine node-by-node so the
dashboard can stream node transitions, tool actions, and findings in real time.
Supports clean execution pausing, checkpoint persistence, and resumption.
"""

import contextlib
import json
import logging
import os
import sys
import threading
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, cast
from uuid import uuid4

from apps.api.database import TERMINAL_STATUSES, Database
from core.config import get_settings
from core.evidence.evidence_vault import EvidenceVault
from core.evidence.trace_writer import TraceWriter
from core.executor.process_runner import terminate_active_processes
from engine.graph import AssessmentOrchestrator, create_initial_state
from integrations.langfuse import LangfuseTracer
from packages.contracts.scope import ScopeDocument, normalize_scope

logger = logging.getLogger(__name__)


def _action_summary(action: dict[str, Any] | None) -> dict[str, Any] | None:
    if not action:
        return None
    return {
        key: action.get(key)
        for key in (
            "action_id",
            "tool_name",
            "action_category",
            "target_host",
            "target_port",
            "step_index",
        )
        if action.get(key) is not None
    }


def _coerce_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (int, float, bool)):
        return str(value)
    try:
        return json.dumps(value, default=str, ensure_ascii=False)
    except Exception:  # noqa: BLE001
        return str(value)


def _phase_for_event(event_type: str, node: str | None = None) -> str:
    n = (node or "").strip().lower()
    if n:
        mapping = {
            "validate_scope": "scope",
            "recon": "recon",
            "normalize_observations": "planning",
            "plan_action": "planning",
            "policy_gate": "policy",
            "execute_tool": "execution",
            "adaptive_recovery": "recovery",
            "verify_finding": "verification",
            "evaluate_completion": "completion",
            "report": "reporting",
        }
        if n in mapping:
            return mapping[n]
    et = event_type.lower()
    if et.startswith("recon"):
        return "recon"
    if "research" in et or "planning" in et or et in {"action_proposed", "replan", "diagnosis"}:
        return "planning"
    if "policy" in et or et in {"action_approved", "action_blocked", "scope_validated"}:
        return "policy"
    if et.startswith("tool") or et in {"observation_discovered", "service_discovered"}:
        return "execution"
    if "finding" in et or "verification" in et:
        return "verification"
    if "completion" in et or "report" in et or "assessment_completed" in et:
        return "reporting"
    if "assessment_failed" in et or "recovery" in et:
        return "recovery"
    return n or "system"


def _default_event_summary(event_type: str, data: dict[str, Any] | None = None) -> str:
    data = data or {}
    action = data.get("action") if isinstance(data.get("action"), dict) else {}
    tool = _coerce_text(data.get("tool") or data.get("tool_name") or action.get("tool_name"))
    target = _coerce_text(
        data.get("target")
        or data.get("target_host")
        or action.get("target_host")
        or ((data.get("target") or {}) if isinstance(data.get("target"), dict) else "")
    )
    if isinstance(data.get("target"), dict):
        target = _coerce_text(data["target"].get("value") or target)
    summaries: dict[str, str] = {
        "assessment_created": "Assessment created",
        "assessment_queued": "Assessment queued for background execution",
        "assessment_requeued": "Assessment re-queued from checkpoint",
        "mode_selected": f"Mode selected: {_coerce_text(data.get('mode') or ('simulation' if data.get('simulation') else 'live'))}",
        "preflight": "Preflight checks completed",
        "scope_validated": "Scope validated",
        "assessment_started": "Assessment started",
        "assessment_paused": "Assessment paused",
        "assessment_resumed": "Assessment resumed",
        "cancel_requested": "Cancellation requested",
        "assessment_completed": f"Assessment completed: {_coerce_text(data.get('outcome') or data.get('status') or 'COMPLETED')}",
        "assessment_failed": f"Assessment failed: {_coerce_text(data.get('failure_code') or data.get('stop_reason') or data.get('error') or 'error')}",
        "recon_started": f"Reconnaissance started{f' on {target}' if target else ''}",
        "recon_completed": "Reconnaissance completed",
        "planning_started": "Planning next action",
        "research_intel": f"Threat intelligence lookup: {_coerce_text(data.get('query') or 'query')}",
        "action_proposed": f"Proposed action: {tool or 'tool'}{f' on {target}' if target else ''}",
        "action_approved": f"Action approved: {tool or 'tool'}",
        "action_blocked": f"Action blocked: {_coerce_text(data.get('denied_reason') or 'policy denial')}",
        "tool_started": f"Started tool: {tool or 'tool'}{f' on {target}' if target else ''}",
        "tool_completed": f"Completed tool: {tool or 'tool'}" + (" (failed)" if data.get("failed") else ""),
        "tool_failed": f"Tool failed: {tool or 'tool'}",
        "tool_output": f"Tool output captured: {tool or 'tool'}",
        "observation_discovered": f"Observation discovered: {_coerce_text(data.get('observation_type') or 'observation')}",
        "service_discovered": f"Service discovered: {_coerce_text(data.get('host') or 'host')}:{_coerce_text(data.get('port') or '?')}",
        "verification_started": "Verification started",
        "verification_layer": f"Verification layer {_coerce_text(data.get('layer') or '')}: {_coerce_text(data.get('status') or ('passed' if data.get('passed') else 'failed'))}",
        "finding_confirmed": f"Finding confirmed: {_coerce_text((data.get('finding') or {}).get('title') if isinstance(data.get('finding'), dict) else data.get('title') or 'finding')}",
        "finding_verified": f"Verified finding: {_coerce_text((data.get('finding') or {}).get('title') if isinstance(data.get('finding'), dict) else data.get('title') or 'finding')}",
        "finding_rejected": f"Finding rejected: {_coerce_text((data.get('finding') or {}).get('title') if isinstance(data.get('finding'), dict) else data.get('title') or 'candidate')}",
        "completion_check": "Evaluated completion criteria",
        "replan": "Replanning after diagnosis",
        "diagnosis": "Diagnosed execution outcome",
        "recovery_started": "Recovery started",
        "report_generated": "Report generated",
        "langfuse_trace_linked": "Langfuse trace linked",
        "node_transition": f"Node transition: {_coerce_text(data.get('node') or '')}",
        "replay_started": "Replaying persisted events",
        "replay_complete": "Replay complete",
        "stream_closed": "Stream closed",
    }
    if event_type in summaries and summaries[event_type].strip(": "):
        return summaries[event_type]
    msg = _coerce_text(data.get("message"))
    if msg:
        return msg
    return event_type.replace("_", " ").strip().capitalize() or "Event"


def _enrich_event_data(
    event_type: str,
    data: dict[str, Any] | None,
    *,
    node: str | None = None,
) -> dict[str, Any]:
    enriched = dict(data or {})
    action = enriched.get("action") if isinstance(enriched.get("action"), dict) else {}
    tool = enriched.get("tool") or enriched.get("tool_name") or action.get("tool_name")
    if tool and "tool" not in enriched:
        enriched["tool"] = tool
    enriched.setdefault("phase", _phase_for_event(event_type, node))
    enriched.setdefault("summary", _default_event_summary(event_type, enriched))

    if "raw_output" not in enriched:
        if isinstance(enriched.get("stdout"), str) or isinstance(enriched.get("stderr"), str):
            stdout = _coerce_text(enriched.get("stdout"))
            stderr = _coerce_text(enriched.get("stderr"))
            if stdout.strip() and stderr.strip():
                enriched["raw_output"] = f"{stdout.rstrip()}\n{stderr.rstrip()}"
            else:
                enriched["raw_output"] = stdout or stderr
        else:
            enriched["raw_output"] = None

    if "evidence" not in enriched:
        evidence: bool | None = None
        if event_type in {"finding_verified", "finding_confirmed"}:
            evidence = True
        elif event_type in {"finding_rejected", "tool_failed"}:
            evidence = False
        elif event_type == "action_blocked":
            evidence = False
        elif event_type == "tool_completed" and bool(enriched.get("failed")):
            evidence = False
        enriched["evidence"] = evidence

    return enriched


def _state_snapshot(state: dict[str, Any], node: str) -> dict[str, Any]:
    completion = state.get("completion") or {}
    budget = state.get("budget") or {}
    recovery = state.get("recovery") or {}
    current_act = state.get("current_action") or {}
    return {
        "node": node,
        "status": state.get("status"),
        "strategy": state.get("current_strategy"),
        "outcome": completion.get("outcome"),
        "assets": len(state.get("discovered_assets", [])),
        "services": len(state.get("discovered_services", [])),
        "observations": len(state.get("observations", [])),
        "findings": len(state.get("findings", [])),
        "evidence": len(state.get("evidence_refs", [])),
        "blocked_actions": len(state.get("blocked_actions", [])),
        "iterations_used": budget.get("iterations_used", 0),
        "current_action": _action_summary(state.get("current_action")),
        "latest_finding": (
            state.get("findings", [])[-1].get("title") if state.get("findings") else None
        ),
        "last_rationale": state.get("last_rationale") or current_act.get("rationale"),
        "stop_reason": state.get("stop_reason"),
        "recovery": recovery if recovery.get("consecutive_failures", 0) > 0 else None,
    }


class AssessmentRunner:
    """Launches assessments on daemon threads and persists every transition."""

    def __init__(
        self,
        database: Database,
        artifacts_dir: Path | str,
        *,
        simulation_default: bool = False,
        model_gateway: Any = None,
        tool_executor: Any = None,
        worker_id: str | None = None,
        lease_seconds: int = 90,
        heartbeat_interval: float = 5.0,
    ) -> None:
        self.database = database
        self.artifacts_dir = Path(artifacts_dir)
        self.simulation_default = simulation_default
        self.model_gateway = model_gateway
        self.tool_executor = tool_executor
        self.worker_id = worker_id
        self.lease_seconds = lease_seconds
        self.heartbeat_interval = heartbeat_interval
        self._active_assessments: set[str] = set()
        self._runner_lock = threading.Lock()

    def is_active(self, assessment_id: str) -> bool:
        """Return True while a worker thread is still executing this assessment."""
        with self._runner_lock:
            return assessment_id in self._active_assessments

    def active_count(self) -> int:
        """Number of assessment threads currently running in this process."""
        with self._runner_lock:
            return len(self._active_assessments)

    def _register(self, assessment_id: str) -> bool:
        with self._runner_lock:
            if assessment_id in self._active_assessments:
                logger.warning(
                    "Assessment %s already has an active worker thread; ignoring duplicate launch",
                    assessment_id,
                )
                return False
            self._active_assessments.add(assessment_id)
            return True

    def _start_heartbeat(self, assessment_id: str) -> threading.Event:
        """Renew the durable job lease while the run is executing."""
        stop = threading.Event()
        worker_id = self.worker_id

        def _beat() -> None:
            while not stop.wait(self.heartbeat_interval):
                try:
                    if worker_id:
                        self.database.heartbeat(
                            assessment_id, worker_id, lease_seconds=self.lease_seconds
                        )
                except Exception:
                    logger.warning("Heartbeat failed for %s", assessment_id, exc_info=True)

        if worker_id:
            threading.Thread(
                target=_beat,
                name=f"argus-heartbeat-{assessment_id}",
                daemon=True,
            ).start()
        return stop

    def start_claimed(self, record: dict[str, Any]) -> bool:
        """Start execution for a job already claimed from the durable queue.

        Loads the latest checkpoint when the job has prior progress so an
        interrupted run continues instead of restarting from scratch.
        """
        assessment_id = str(record["id"])
        if not self._register(assessment_id):
            return False

        scope = normalize_scope(record["scope"])
        scope_raw = record.get("scope_raw") or ""
        target = record.get("target") or {}
        objective = record.get("objective") or {"type": "autonomous_pentest"}
        obj_dict = objective if isinstance(objective, dict) else {"type": str(objective)}
        simulation = bool(record.get("simulation", self.simulation_default))
        max_iterations = int(record.get("max_iterations") or 10)

        initial_state, resume_from_node = self._load_resume_state(assessment_id, record)

        thread = threading.Thread(
            target=self._execute,
            args=(
                assessment_id,
                scope,
                scope_raw,
                target,
                obj_dict,
                simulation,
                max_iterations,
                initial_state,
            ),
            kwargs={"resume_from_node": resume_from_node},
            name=f"argus-assessment-{assessment_id}",
            daemon=True,
        )
        thread.start()
        return True

    def _load_resume_state(
        self, assessment_id: str, record: dict[str, Any]
    ) -> tuple[dict[str, Any] | None, str | None]:
        """Return (checkpoint state, resume node) when a job has prior progress."""
        state: Any = None
        node: str | None = None
        checkpoint = self.database.get_latest_checkpoint(assessment_id)
        if checkpoint:
            try:
                payload = json.loads(checkpoint["checkpoint_blob"].decode("utf-8"))
                if isinstance(payload, dict) and "state" in payload:
                    state = payload["state"]
                    node = payload.get("node")
                else:
                    state = payload
            except Exception:  # noqa: BLE001 - corrupt checkpoint falls back to row state
                state = None
        if state is None:
            state = record.get("state")
            node = record.get("resume_from_node")
        if isinstance(state, str):
            try:
                state = json.loads(state)
            except Exception:  # noqa: BLE001
                return None, None
        if not isinstance(state, dict):
            return None, None

        budget = state.get("budget") or {}
        progressed = bool(
            budget.get("iterations_used")
            or state.get("action_history")
            or state.get("discovered_assets")
            or state.get("discovered_services")
            or state.get("findings")
        )
        if not progressed:
            return None, None

        # Reset terminal completion flags so resumed execution actually executes
        # remaining iterations instead of immediately fast-forwarding to the report node.
        state["status"] = "RUNNING"
        state["stop_reason"] = None
        if isinstance(state.get("completion"), dict):
            state["completion"]["is_completed"] = False
            state["completion"]["outcome"] = "IN_PROGRESS"
            state["completion"]["summary"] = None

        if not node:
            if state.get("findings") or state.get("action_history"):
                node = "plan_action"
            elif state.get("discovered_services") or state.get("discovered_assets"):
                node = "normalize_observations"
        return state, node

    def _emit(
        self,
        assessment_id: str,
        event_type: str,
        *,
        node: str | None = None,
        data: dict[str, Any] | None = None,
        severity: str = "info",
        evidence_id: str | None = None,
        mode: str = "live",
        trace_writer: TraceWriter | None = None,
    ) -> int:
        enriched = _enrich_event_data(event_type, data, node=node)
        evt_id = self.database.append_event(
            assessment_id,
            event_type,
            node=node,
            data=enriched,
            severity=severity,
            evidence_id=evidence_id or enriched.get("evidence_id"),
            mode=mode,
        )
        if trace_writer is not None:
            with contextlib.suppress(Exception):
                trace_writer.append_event(
                    event_type=event_type,
                    payload=enriched,
                    node=node,
                    mode=mode,
                    severity=severity,
                    evidence_id=evidence_id or enriched.get("evidence_id"),
                )
        return evt_id

    def _emit_discovery_events(
        self,
        assessment_id: str,
        state: dict[str, Any],
        node: str,
        emitted_observations: set[str],
        emitted_services: set[str],
        trace_writer: TraceWriter | None = None,
        mode: str = "live",
    ) -> None:
        """Publish newly discovered links/services as individual SSE events."""
        emitted = 0
        for obs in state.get("observations") or []:
            if not isinstance(obs, dict):
                continue
            data = obs.get("data") or {}
            key = json.dumps(
                [obs.get("tool"), obs.get("observation_type"), obs.get("target"), data],
                sort_keys=True,
                default=str,
            )
            if key in emitted_observations:
                continue
            emitted_observations.add(key)
            if emitted >= 100:
                continue
            emitted += 1
            url = (
                data.get("url")
                or data.get("matched_at")
                or data.get("endpoint")
                or data.get("host")
                or obs.get("target")
            )
            ev_id = obs.get("raw_evidence_id")
            obs_payload = {
                "tool": obs.get("tool"),
                "observation_type": obs.get("observation_type"),
                "target": obs.get("target"),
                "url": url,
                "port": data.get("port"),
                "protocol": data.get("protocol"),
                "service": data.get("service"),
                "product": data.get("product"),
                "version": data.get("version"),
                "name": data.get("name") or data.get("template_id"),
                "severity": obs.get("severity_hint"),
                "evidence_id": ev_id,
            }
            self._emit(
                assessment_id,
                "observation_discovered",
                node=node,
                data=obs_payload,
                evidence_id=ev_id,
                mode=mode,
                trace_writer=trace_writer,
            )
            self._emit(
                assessment_id,
                "tool_output",
                node=node,
                data=obs_payload,
                evidence_id=ev_id,
                mode=mode,
                trace_writer=trace_writer,
            )

        for svc in state.get("discovered_services") or []:
            if not isinstance(svc, dict):
                continue
            key = json.dumps(
                [svc.get("host"), svc.get("port"), svc.get("protocol")],
                sort_keys=True,
                default=str,
            )
            if key in emitted_services:
                continue
            emitted_services.add(key)
            self._emit(
                assessment_id,
                "service_discovered",
                node=node,
                data={
                    "host": svc.get("host"),
                    "port": svc.get("port"),
                    "protocol": svc.get("protocol") or "tcp",
                    "service": svc.get("service"),
                    "product": svc.get("product"),
                    "version": svc.get("version"),
                    "link": f"{svc.get('host')}:{svc.get('port')}",
                },
                mode=mode,
                trace_writer=trace_writer,
            )

    def launch(
        self,
        assessment_id: str,
        *,
        scope: ScopeDocument,
        scope_raw: str,
        target: dict[str, Any],
        objective: dict[str, Any],
        simulation: bool,
        max_iterations: int,
        initial_state: dict[str, Any] | None = None,
        resume_from_node: str | None = None,
        already_claimed: bool = False,
    ) -> bool:
        # Claim the run atomically before the thread starts. Without this, the
        # row is still QUEUED and a background worker can claim and execute the
        # very same assessment a second time.
        if not already_claimed:
            worker_id = self.worker_id or f"api-inline-{os.getpid()}"
            if not self.worker_id:
                self.worker_id = worker_id
            if not self.database.claim_inline(
                assessment_id, worker_id, lease_seconds=self.lease_seconds
            ):
                logger.warning(
                    "Assessment %s was already claimed by another executor; "
                    "skipping inline launch",
                    assessment_id,
                )
                return False

        # If an active worker is currently exiting/pausing, wait briefly for it to unregister
        deadline = time.time() + 3.0
        while not self._register(assessment_id):
            if time.time() >= deadline:
                # Another thread in this process already owns the run. Leave the
                # claim untouched so the live run keeps renewing its lease.
                return False
            time.sleep(0.05)

        thread = threading.Thread(
            target=self._execute,
            args=(
                assessment_id,
                scope,
                scope_raw,
                target,
                objective,
                simulation,
                max_iterations,
                initial_state,
            ),
            kwargs={"resume_from_node": resume_from_node},
            name=f"argus-assessment-{assessment_id}",
            daemon=True,
        )
        thread.start()
        return True

    def _finalize_prestart_cancellation(self, assessment_id: str) -> None:
        """Close out a run that was cancelled before its worker started."""
        record = self.database.get(assessment_id) or {}
        if record.get("status") != "CANCELLED":
            now_iso = datetime.now(UTC).isoformat()
            self.database.update_assessment(
                assessment_id,
                status="CANCELLED",
                outcome="CANCELLED",
                summary="Assessment cancelled before execution.",
                completed_at=now_iso,
            )
            self.database.append_event(
                assessment_id,
                "assessment_completed",
                data={
                    "status": "CANCELLED",
                    "outcome": "CANCELLED",
                    "summary": "Assessment cancelled before execution.",
                },
            )
        with self._runner_lock:
            self._active_assessments.discard(assessment_id)
        try:
            self.database.release_job(assessment_id, self.worker_id)
        except Exception:
            logger.warning(
                "Failed to release job lease for %s", assessment_id, exc_info=True
            )

    def _execute(
        self,
        assessment_id: str,
        scope: ScopeDocument,
        scope_raw: str,
        target: dict[str, Any],
        objective: dict[str, Any],
        simulation: bool,
        max_iterations: int,
        initial_state: dict[str, Any] | None = None,
        resume_from_node: str | None = None,
    ) -> None:
        # A cancel can arrive in the small window between enqueue/launch and the
        # worker actually starting (the row is still QUEUED). Never resurrect a
        # run that was already cancelled before it began executing.
        if self.database.is_cancel_requested(assessment_id):
            self._finalize_prestart_cancellation(assessment_id)
            return

        mode_str = "simulation" if simulation else "live"
        trace_writer = TraceWriter(self.artifacts_dir, assessment_id)

        if self.database.is_cancel_requested(assessment_id):
            self._finalize_prestart_cancellation(assessment_id)
            return

        self.database.update_assessment(assessment_id, status="RUNNING")
        stop_heartbeat = self._start_heartbeat(assessment_id)
        self._emit(
            assessment_id,
            "mode_selected",
            data={"mode": mode_str, "simulation": simulation},
            mode=mode_str,
            trace_writer=trace_writer,
        )
        self._emit(
            assessment_id,
            "preflight",
            data={"mode": mode_str, "status": "READY"},
            mode=mode_str,
            trace_writer=trace_writer,
        )
        self._emit(
            assessment_id,
            "assessment_started",
            data={"mode": mode_str, "simulation": simulation},
            mode=mode_str,
            trace_writer=trace_writer,
        )

        existing_record = self.database.get(assessment_id) or {}
        existing_trace_id = existing_record.get("langfuse_trace_id")
        tracer = LangfuseTracer()
        trace_id, session_id = tracer.start_assessment_trace(
            assessment_id=assessment_id,
            target=target,
            objective=objective,
            scope_id=scope.assessment_id,
            simulation=simulation,
            max_iterations=max_iterations,
            trace_id=existing_trace_id,
        )
        if trace_id:
            self.database.update_assessment(
                assessment_id,
                langfuse_trace_id=trace_id,
                langfuse_session_id=session_id,
            )
            self.database.append_event(
                assessment_id,
                "langfuse_trace_linked",
                node="orchestrator",
                data={
                    "langfuse_trace_id": trace_id,
                    "langfuse_session_id": session_id,
                    "langfuse_url": tracer.get_trace_url(trace_id),
                },
            )

        skip_recon = bool(
            initial_state
            and resume_from_node
            and resume_from_node not in {"validate_scope", "recon"}
        )
        orchestrator = AssessmentOrchestrator(
            scope=scope,
            evidence_vault=EvidenceVault(base_dir=self.artifacts_dir),
            model_gateway=self.model_gateway,
            tool_executor=self.tool_executor,
            simulation_mode=simulation,
            cancel_check=lambda: self.database.is_cancel_requested(assessment_id),
            tracer=tracer,
            skip_recon=skip_recon,
        )

        if initial_state is None:
            state_dict = create_initial_state(
                assessment_id=assessment_id,
                target=target,
                objective=objective,
                scope=scope,
                scope_yaml_raw=scope_raw,
                max_iterations=max_iterations,
            )
            state = cast(dict[str, Any], dict(state_dict))
        else:
            state = dict(initial_state)

        if trace_id:
            state["langfuse_trace_id"] = trace_id
            state["langfuse_session_id"] = session_id

        # The graph stream path bypasses orchestrator.run(), so the wall-clock
        # start marker must be established here. Duration budgets and the
        # report's elapsed-time line both depend on it.
        if not state.get("started_at"):
            state["started_at"] = datetime.now(UTC).isoformat()
        self.database.update_assessment(assessment_id, started_at=state["started_at"])

        paused = False
        cancelled = False
        emitted_findings: set[str] = set()
        if initial_state and initial_state.get("findings"):
            for f in initial_state["findings"]:
                k = str(f.get("finding_id") or f.get("id") or f.get("title") or "")
                if k:
                    emitted_findings.add(k)
        if self.database:
            try:
                for f in self.database.get_findings(assessment_id):
                    k = str(f.get("finding_id") or f.get("id") or f.get("title") or "")
                    if k:
                        emitted_findings.add(k)
            except Exception:
                pass
        emitted_observations: set[str] = set()
        emitted_services: set[str] = set()
        active_action: dict[str, Any] | None = None
        try:
            eff_max_iter = int(
                (state.get("budget") or {}).get("max_iterations")
                or max_iterations
                or 20
            )
            graph_config = {
                "recursion_limit": orchestrator.compute_recursion_limit(eff_max_iter)
            }
            for chunk in orchestrator.graph.stream(
                cast(Any, state), config=graph_config, stream_mode="updates"
            ):
                if self.database.is_cancel_requested(assessment_id):
                    terminate_active_processes(assessment_id)
                    cancelled = True
                    break

                for node, update in chunk.items():
                    prev_evidence_count = len(state.get("evidence_refs", []))
                    prev_exec_count = len(state.get("executed_actions", []))
                    if isinstance(update, dict):
                        state.update(update)

                    # Persist state update
                    self.database.update_assessment(
                        assessment_id,
                        state_json=json.dumps(state, default=str),
                    )

                    # Persist checkpoint after every graph node (Item 3)
                    chk_id = f"chk-{assessment_id}-{node}-{int(time.time() * 1000)}"
                    chk_data = {
                        "state": state,
                        "node": str(node),
                        "iteration_number": state.get("budget", {}).get("iterations_used", 0),
                        "evidence_refs": state.get("evidence_refs", []),
                        "action_history": state.get("action_history", []),
                        "token_totals": {
                            "prompt_tokens": state.get("prompt_tokens") or state.get("budget", {}).get("prompt_tokens", 0),
                            "completion_tokens": state.get("completion_tokens") or state.get("budget", {}).get("completion_tokens", 0),
                            "total_tokens": state.get("budget", {}).get("total_tokens_used", 0),
                            "model_calls": state.get("budget", {}).get("model_calls_used", 0),
                        },
                        "timestamp": datetime.now(UTC).isoformat(),
                    }
                    self.database.save_checkpoint(
                        checkpoint_id=chk_id,
                        assessment_id=assessment_id,
                        thread_id=f"thread-{assessment_id}",
                        checkpoint_blob=json.dumps(chk_data, default=str).encode("utf-8"),
                    )

                    # Append legacy node_transition event
                    self._emit(
                        assessment_id,
                        "node_transition",
                        node=str(node),
                        data=_state_snapshot(state, str(node)),
                        mode=mode_str,
                        trace_writer=trace_writer,
                    )

                    # Append specific Spec 06 SSE events
                    if node == "validate_scope":
                        self._emit(
                            assessment_id,
                            "scope_validated",
                            node=str(node),
                            data={"target": target, "scope_id": scope.assessment_id},
                            mode=mode_str,
                            trace_writer=trace_writer,
                        )
                        if state.get("status") != "FAILED":
                            self._emit(
                                assessment_id,
                                "recon_started",
                                node=str(node),
                                data={
                                    "target": target,
                                    "message": "Running service discovery (nmap) against the target",
                                },
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                    elif node == "recon":
                        new_recon_refs = (state.get("evidence_refs") or [])[prev_evidence_count:]
                        for ref in new_recon_refs:
                            ev_id = (ref or {}).get("evidence_id") or (ref or {}).get("id")
                            tool_name = _coerce_text((ref or {}).get("tool") or (ref or {}).get("tool_name") or "recon")
                            target_host = _coerce_text((ref or {}).get("target_host") or (state.get("target") or {}).get("value"))
                            raw_output = ""
                            if ev_id:
                                try:
                                    raw_output = orchestrator.evidence_vault.read_artifact_content(
                                        assessment_id, str(ev_id)
                                    ) or ""
                                except Exception:  # noqa: BLE001
                                    raw_output = ""
                            self._emit(
                                assessment_id,
                                "tool_output",
                                node=str(node),
                                data={
                                    "tool": tool_name,
                                    "action": {
                                        "tool_name": tool_name,
                                        "target_host": target_host,
                                    },
                                    "summary": f"Recon tool output: {tool_name}" + (f" on {target_host}" if target_host else ""),
                                    "phase": "recon",
                                    "raw_output": raw_output,
                                    "evidence": None,
                                },
                                evidence_id=str(ev_id) if ev_id else None,
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                            self._emit(
                                assessment_id,
                                "tool_completed",
                                node=str(node),
                                data={
                                    "tool": tool_name,
                                    "action": {
                                        "tool_name": tool_name,
                                        "target_host": target_host,
                                    },
                                    "failed": False,
                                    "summary": f"Completed recon tool: {tool_name}" + (f" on {target_host}" if target_host else ""),
                                    "phase": "recon",
                                    "raw_output": raw_output,
                                    "evidence": None,
                                },
                                evidence_id=str(ev_id) if ev_id else None,
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                        self._emit(
                            assessment_id,
                            "recon_completed",
                            node=str(node),
                            data={
                                "assets": state.get("discovered_assets", []),
                                "services": state.get("discovered_services", []),
                                "summary": "Reconnaissance completed",
                                "phase": "recon",
                                "evidence": None,
                                "raw_output": None,
                            },
                            mode=mode_str,
                            trace_writer=trace_writer,
                        )
                    elif node == "normalize_observations":
                        self._emit(
                            assessment_id,
                            "planning_started",
                            node=str(node),
                            data={
                                "message": "Normalizing observations and asking the planner for the next action",
                                "observations": len(state.get("observations", [])),
                            },
                            mode=mode_str,
                            trace_writer=trace_writer,
                        )
                    elif node == "plan_action":
                        action = state.get("current_action")
                        latest_research = update.get("latest_research") if isinstance(update, dict) else None
                        if latest_research:
                            self._emit(
                                assessment_id,
                                "research_intel",
                                node=str(node),
                                data={
                                    "query": latest_research.get("query", ""),
                                    "sources": latest_research.get("sources", []),
                                    "iteration": latest_research.get("iteration", 1),
                                },
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                        elif action:
                            active_action = _action_summary(action)
                            proposed_tool = _coerce_text(action.get("tool_name") or "tool")
                            proposed_target = _coerce_text(action.get("target_host") or "")
                            self._emit(
                                assessment_id,
                                "action_proposed",
                                node=str(node),
                                data={
                                    "action": active_action,
                                    "rationale": action.get("rationale", ""),
                                    "tool_name": action.get("tool_name", ""),
                                    "target_host": action.get("target_host", ""),
                                    "tool": proposed_tool,
                                    "phase": "planning",
                                    "summary": f"Proposed action: {proposed_tool}" + (f" on {proposed_target}" if proposed_target else ""),
                                    "evidence": None,
                                    "raw_output": None,
                                },
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                    elif node == "policy_gate":
                        action = state.get("current_action")
                        strategy = state.get("current_strategy")
                        if strategy == "BLOCKED":
                            blocked_record = state.get("blocked_actions", [{}])[-1] if state.get("blocked_actions") else {}
                            blocked_tool = _coerce_text((action or {}).get("tool_name") or "tool")
                            self._emit(
                                assessment_id,
                                "action_blocked",
                                node=str(node),
                                data={
                                    "action": _action_summary(action),
                                    "denied_reason": blocked_record.get("denied_reason") or "Action blocked by policy firewall (out of scope)",
                                    "target_host": action.get("target_host") if action else None,
                                    "tool_name": action.get("tool_name") if action else None,
                                    "tool": blocked_tool,
                                    "phase": "policy",
                                    "summary": f"Attempt failed: {blocked_tool} blocked by policy",
                                    "evidence": False,
                                    "raw_output": None,
                                },
                                severity="warning",
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                        elif action:
                            active_action = _action_summary(action)
                            approved_tool = _coerce_text(action.get("tool_name") or "tool")
                            approved_target = _coerce_text(action.get("target_host") or "")
                            self._emit(
                                assessment_id,
                                "action_approved",
                                node=str(node),
                                data={
                                    "action": active_action,
                                    "tool": approved_tool,
                                    "phase": "policy",
                                    "summary": f"Action approved: {approved_tool}" + (f" on {approved_target}" if approved_target else ""),
                                    "evidence": None,
                                    "raw_output": None,
                                },
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                            self._emit(
                                assessment_id,
                                "tool_started",
                                node=str(node),
                                data={
                                    "tool": action.get("tool_name"),
                                    "argv": action.get("arguments"),
                                    "target": action.get("target_host"),
                                    "timeout": action.get("timeout", 120),
                                    "action": active_action,
                                    "arguments": action.get("arguments") if action else None,
                                    "message": "Executing policy-approved tool",
                                    "phase": "execution",
                                    "summary": f"Started tool: {approved_tool}" + (f" on {approved_target}" if approved_target else ""),
                                    "evidence": None,
                                    "raw_output": None,
                                },
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                    elif node == "execute_tool":
                        action = active_action or _action_summary(state.get("current_action"))
                        recovery = state.get("recovery") or {}
                        recovering = bool(
                            recovery.get("last_failure_type")
                            and recovery.get("consecutive_failures", 0) > 0
                        )

                        tool_name = _coerce_text(
                            (action or {}).get("tool_name")
                            or recovery.get("last_failed_tool")
                            or "tool"
                        )
                        tool_target = _coerce_text(
                            (action or {}).get("target_host")
                            or (state.get("target") or {}).get("value")
                        )

                        # Extract raw tool output for the terminal/event feed.
                        raw_output = ""
                        last_exec = (state.get("executed_actions") or [])[-1] if (state.get("executed_actions") or []) else {}
                        if isinstance(last_exec, dict):
                            stdout = _coerce_text(last_exec.get("stdout"))
                            stderr = _coerce_text(last_exec.get("stderr"))
                            if stdout.strip() or stderr.strip():
                                if stdout.strip() and stderr.strip() and stderr.strip() not in stdout:
                                    raw_output = f"{stdout.rstrip()}\n{stderr.rstrip()}"
                                else:
                                    raw_output = stdout or stderr
                        if not raw_output:
                            last_ref = (state.get("evidence_refs") or [])[-1] if (state.get("evidence_refs") or []) else {}
                            ev_id = last_ref.get("evidence_id") or last_ref.get("id") if isinstance(last_ref, dict) else None
                            if ev_id:
                                try:
                                    raw_output = orchestrator.evidence_vault.read_artifact_content(
                                        assessment_id, str(ev_id)
                                    ) or ""
                                except Exception:  # noqa: BLE001
                                    raw_output = ""

                        exec_evidence_id = None
                        if isinstance((state.get("evidence_refs") or [])[-1] if (state.get("evidence_refs") or []) else None, dict):
                            exec_evidence_id = (state.get("evidence_refs") or [])[-1].get("evidence_id") or (state.get("evidence_refs") or [])[-1].get("id")

                        if recovering:
                            self._emit(
                                assessment_id,
                                "tool_failed",
                                node=str(node),
                                data={
                                    "tool": tool_name,
                                    "action": action,
                                    "failure_type": recovery.get("last_failure_type"),
                                    "error": str(recovery.get("last_error") or "Tool execution failed"),
                                    "message": f"Tool execution failed: {recovery.get('last_failure_type')}",
                                    "summary": f"Tool failed: {tool_name}" + (f" on {tool_target}" if tool_target else ""),
                                    "raw_output": raw_output,
                                    "phase": "execution",
                                    "evidence": False,
                                },
                                severity="warning",
                                evidence_id=exec_evidence_id,
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                        else:
                            self._emit(
                                assessment_id,
                                "tool_output",
                                node=str(node),
                                data={
                                    "tool": tool_name,
                                    "action": action,
                                    "observations": len(state.get("observations", [])),
                                    "evidence_refs": len(state.get("evidence_refs", [])),
                                    "message": "Tool execution finished; observations captured",
                                    "summary": f"Tool output: {tool_name}" + (f" on {tool_target}" if tool_target else ""),
                                    "raw_output": raw_output,
                                    "phase": "execution",
                                    "evidence": None,
                                },
                                evidence_id=exec_evidence_id,
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                        self._emit(
                            assessment_id,
                            "tool_completed",
                            node=str(node),
                            data={
                                "tool": tool_name,
                                "action": action,
                                "failed": recovering,
                                "failure_type": recovery.get("last_failure_type") if recovering else None,
                                "message": (
                                    f"Tool execution failed: {recovery.get('last_failure_type')}"
                                    if recovering
                                    else "Tool execution finished; parsing observations"
                                ),
                                "summary": (
                                    f"Attempt failed: {tool_name}" + (f" on {tool_target}" if tool_target else "")
                                    if recovering
                                    else f"Completed tool: {tool_name}" + (f" on {tool_target}" if tool_target else "")
                                ),
                                "raw_output": raw_output,
                                "phase": "execution",
                                "evidence": False if recovering else None,
                            },
                            severity="warning" if recovering else "info",
                            evidence_id=exec_evidence_id,
                            mode=mode_str,
                            trace_writer=trace_writer,
                        )
                        # Sync evidence artifacts to DB
                        for ref in state.get("evidence_refs", []):
                            ev_id = ref.get("evidence_id") or ref.get("id")
                            if ev_id:
                                self.database.save_evidence_artifact(
                                    assessment_id=assessment_id,
                                    tool_name=ref.get("tool_name", "unknown"),
                                    sha256=ref.get("sha256", ""),
                                    file_path=ref.get("file_path", ""),
                                    artifact_id=ev_id,
                                )
                        recovery = state.get("recovery") or {}
                        recovering = bool(
                            recovery.get("last_failure_type")
                            and recovery.get("consecutive_failures", 0) > 0
                        )
                        next_event = "recovery_started" if recovering else "verification_started"
                        self._emit(
                            assessment_id,
                            next_event,
                            node=str(node),
                            data={
                                "message": (
                                    "Analyzing the tool failure and planning a recovery action"
                                    if recovering
                                    else "Verifying observations and attaching evidence"
                                ),
                                "evidence_count": len(state.get("evidence_refs", [])),
                                "summary": (
                                    "Recovery started after tool failure"
                                    if recovering
                                    else "Verification started"
                                ),
                                "phase": "recovery" if recovering else "verification",
                                "tool": tool_name,
                                "evidence": False if recovering else None,
                            },
                            evidence_id=exec_evidence_id,
                            mode=mode_str,
                            trace_writer=trace_writer,
                        )
                    elif node == "adaptive_recovery":
                        recovery = state.get("recovery") or {}
                        self._emit(
                            assessment_id,
                            "diagnosis",
                            node=str(node),
                            data={
                                "failure_type": recovery.get("last_failure_type"),
                                "consecutive_failures": recovery.get("consecutive_failures", 0),
                                "message": "Adaptive recovery diagnosed failure and planned strategy",
                            },
                            severity="warning",
                            mode=mode_str,
                            trace_writer=trace_writer,
                        )
                        self._emit(
                            assessment_id,
                            "replan",
                            node=str(node),
                            data={"strategy": state.get("current_strategy")},
                            mode=mode_str,
                            trace_writer=trace_writer,
                        )
                        self._emit(
                            assessment_id,
                            "recovery_started",
                            node=str(node),
                            data={"message": "Adaptive recovery is selecting a fallback strategy"},
                            mode=mode_str,
                            trace_writer=trace_writer,
                        )
                    elif node == "verify_finding":
                        from core.findings.finding_verifier import deduplicate_findings
                        findings = deduplicate_findings(state.get("findings", []))
                        state["findings"] = findings
                        for f in findings:
                            finding_key = str(
                                f.get("finding_id") or f.get("id") or f.get("title") or ""
                            )
                            self.database.save_finding(assessment_id, f)
                            if finding_key and finding_key in emitted_findings:
                                continue
                            if finding_key:
                                emitted_findings.add(finding_key)
                            finding_title = _coerce_text(f.get("title") or "Security finding")
                            finding_tool = _coerce_text(f.get("tool_name") or f.get("affected_service") or "verification")
                            self._emit(
                                assessment_id,
                                "finding_confirmed",
                                node=str(node),
                                data={
                                    "finding": f,
                                    "tool": finding_tool,
                                    "phase": "verification",
                                    "summary": f"Finding confirmed: {finding_title}",
                                    "evidence": None,
                                    "raw_output": None,
                                },
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                            self._emit(
                                assessment_id,
                                "finding_verified",
                                node=str(node),
                                data={
                                    "finding": f,
                                    "tool": finding_tool,
                                    "phase": "verification",
                                    "summary": f"Verified finding: {finding_title}",
                                    "evidence": True,
                                    "raw_output": None,
                                },
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                            verif = f.get("verification")
                            if verif and isinstance(verif, dict):
                                for layer_name in ("integrity", "validity", "exploitability"):
                                    layer_data = verif.get(layer_name)
                                    if layer_data:
                                        self._emit(
                                            assessment_id,
                                            "verification_layer",
                                            node=str(node),
                                            data={
                                                "finding_id": f.get("finding_id"),
                                                "layer": layer_name,
                                                "status": layer_data.get("status"),
                                                "method": layer_data.get("method"),
                                                "checks": layer_data.get("checks", []),
                                                "reason": layer_data.get("reason"),
                                                "tool": "verification",
                                                "phase": "verification",
                                                "summary": f"Verification {layer_name}: {_coerce_text(layer_data.get('status') or 'checked')}",
                                                "evidence": None,
                                                "raw_output": None,
                                            },
                                            mode=mode_str,
                                            trace_writer=trace_writer,
                                        )
                        for rf in state.get("rejected_findings", []):
                            rf_key = str(rf.get("finding_id") or rf.get("title") or "")
                            if rf_key and rf_key in emitted_findings:
                                continue
                            if rf_key:
                                emitted_findings.add(rf_key)
                            rf_title = _coerce_text(rf.get("title") or "Candidate finding")
                            self._emit(
                                assessment_id,
                                "finding_rejected",
                                node=str(node),
                                data={
                                    "finding": rf,
                                    "reason": rf.get("impact") or rf.get("description"),
                                    "tool": "verification",
                                    "phase": "verification",
                                    "summary": f"Attempt failed: {rf_title} rejected",
                                    "evidence": False,
                                    "raw_output": None,
                                },
                                severity="warning",
                                mode=mode_str,
                                trace_writer=trace_writer,
                            )
                    elif node == "evaluate_completion":
                        completion = state.get("completion") or {}
                        self._emit(
                            assessment_id,
                            "completion_check",
                            node=str(node),
                            data={
                                "is_completed": completion.get("is_completed", False),
                                "outcome": completion.get("outcome"),
                                "message": "Evaluating whether the assessment objective is satisfied",
                            },
                            mode=mode_str,
                            trace_writer=trace_writer,
                        )
                    elif node == "report":
                        self._emit(
                            assessment_id,
                            "report_generated",
                            node=str(node),
                            data={"report_path": state.get("report_path")},
                            mode=mode_str,
                            trace_writer=trace_writer,
                        )

                    # Stream newly discovered endpoints, services, and links so a
                    # client that reconnects later sees every step, not just nodes.
                    self._emit_discovery_events(
                        assessment_id,
                        state,
                        str(node),
                        emitted_observations,
                        emitted_services,
                        trace_writer=trace_writer,
                        mode=mode_str,
                    )

                    # Pacing delay between node transitions for human-observable execution telemetry (Item 6)
                    delay = float(getattr(get_settings(), "NODE_PACING_SECONDS", 0.8))
                    if delay > 0:
                        time.sleep(delay)

                    # Check for pause request at safe node boundary
                    if self.database.is_pause_requested(assessment_id):
                        checkpoint_id = f"chk-{uuid4().hex[:12]}"
                        checkpoint_blob = json.dumps(state, default=str).encode("utf-8")
                        self.database.save_checkpoint(
                            checkpoint_id=checkpoint_id,
                            assessment_id=assessment_id,
                            thread_id=f"thread-{assessment_id}",
                            checkpoint_blob=checkpoint_blob,
                        )
                        self.database.update_assessment(
                            assessment_id,
                            status="PAUSED",
                            state_json=json.dumps(state, default=str),
                            resume_from_node=str(node),
                        )
                        self.database.append_event(
                            assessment_id,
                            "assessment_paused",
                            node=str(node),
                            data={
                                "checkpoint_id": checkpoint_id,
                                "node": str(node),
                                "iterations_used": state.get("budget", {}).get(
                                    "iterations_used", 0
                                ),
                            },
                        )
                        paused = True
                        break

                    # Check for cancel request at safe node boundary
                    if self.database.is_cancel_requested(assessment_id):
                        terminate_active_processes(assessment_id)
                        cancelled = True
                        break

                if paused or cancelled:
                    break

            if paused:
                return

            if self.database.is_cancel_requested(assessment_id):
                terminate_active_processes(assessment_id)
                completion = dict(state.get("completion") or {})
                completion.update(
                    {
                        "is_completed": True,
                        "outcome": "CANCELLED",
                        "summary": "Assessment cancelled by user request. State was preserved.",
                    }
                )
                state["completion"] = completion
                state["status"] = "CANCELLED"
                try:
                    state.update(orchestrator.report_node(cast(Any, state)))
                except Exception as exc:  # noqa: BLE001 - report is best-effort
                    logger.warning(
                        "Report generation failed for cancelled assessment %s: %s",
                        assessment_id,
                        exc,
                    )

            now_iso = datetime.now(UTC).isoformat()
            status = str(state.get("status") or "FAILED")
            completion = state.get("completion") or {}
            report_path = state.get("report_path")
            report_pdf = None
            if report_path:
                candidate = Path(report_path).with_suffix(".pdf")
                if candidate.exists():
                    report_pdf = str(candidate)

            final_status = status if status in TERMINAL_STATUSES else "COMPLETED"
            error_val = None
            failure_code = None
            failure_message = None
            if final_status == "FAILED" or completion.get("outcome") == "FAILED":
                error_val = state.get("stop_reason") or completion.get("summary") or "Assessment ended in failed state"
                from core.errors import classify_failure
                failure_code = classify_failure(error_val)
                failure_message = str(error_val)

            self.database.update_assessment(
                assessment_id,
                status=final_status,
                outcome=completion.get("outcome"),
                summary=completion.get("summary"),
                error=error_val,
                failure_code=failure_code,
                failure_message=failure_message,
                report_markdown=state.get("report_markdown"),
                report_path_md=report_path,
                report_path_pdf=report_pdf,
                state_json=json.dumps(state, default=str),
                completed_at=now_iso,
            )
            if final_status == "FAILED" or completion.get("outcome") == "FAILED":
                self._emit(
                    assessment_id,
                    "assessment_failed",
                    data={
                        "status": final_status,
                        "error": error_val,
                        "failure_code": failure_code,
                        "failure_message": failure_message,
                        "stop_reason": state.get("stop_reason") or error_val,
                        "summary": completion.get("summary"),
                    },
                    severity="error",
                    mode=mode_str,
                    trace_writer=trace_writer,
                )
            else:
                self._emit(
                    assessment_id,
                    "assessment_completed",
                    data={
                        "status": final_status,
                        "outcome": completion.get("outcome"),
                        "summary": completion.get("summary"),
                        "report_available": bool(report_path),
                    },
                    mode=mode_str,
                    trace_writer=trace_writer,
                )
        except Exception as exc:  # noqa: BLE001 - background worker must fail closed
            message = f"{type(exc).__name__}: {exc}"
            from core.errors import classify_failure
            failure_code = classify_failure(exc)
            # Keep the stack trace in the service log so failures are diagnosable
            # without reproducing the run.
            logger.exception("Assessment %s failed: %s", assessment_id, message)

            # Persist exception checkpoint before marking assessment FAILED (Item 3)
            chk_id = f"chk-{uuid4().hex[:12]}"
            chk_data = {
                "state": state,
                "node": "failed",
                "iteration_number": state.get("budget", {}).get("iterations_used", 0),
                "evidence_refs": state.get("evidence_refs", []),
                "action_history": state.get("action_history", []),
                "token_totals": {
                    "prompt_tokens": state.get("prompt_tokens") or state.get("budget", {}).get("prompt_tokens", 0),
                    "completion_tokens": state.get("completion_tokens") or state.get("budget", {}).get("completion_tokens", 0),
                    "total_tokens": state.get("budget", {}).get("total_tokens_used", 0),
                    "model_calls": state.get("budget", {}).get("model_calls_used", 0),
                },
                "error": message,
                "timestamp": datetime.now(UTC).isoformat(),
            }
            try:
                self.database.save_checkpoint(
                    checkpoint_id=chk_id,
                    assessment_id=assessment_id,
                    thread_id=f"thread-{assessment_id}",
                    checkpoint_blob=json.dumps(chk_data, default=str).encode("utf-8"),
                )
            except Exception:
                logger.warning("Failed to persist exception checkpoint for %s", assessment_id, exc_info=True)

            self.database.update_assessment(
                assessment_id,
                status="FAILED",
                outcome="FAILED",
                error=message,
                failure_code=failure_code,
                failure_message=message,
                state_json=json.dumps(state, default=str),
                completed_at=datetime.now(UTC).isoformat(),
            )
            stop_reason = state.get("stop_reason") or message
            self._emit(
                assessment_id,
                "assessment_failed",
                data={
                    "error": message,
                    "failure_code": failure_code,
                    "failure_message": message,
                    "stop_reason": stop_reason,
                    "summary": state.get("completion", {}).get("summary"),
                },
                severity="error",
                mode=mode_str,
                trace_writer=trace_writer,
            )
        finally:
            stop_heartbeat.set()
            if tracer.is_enabled:
                tracer.end_assessment_trace(
                    status=str(state.get("status") or "FAILED"),
                    outcome=state.get("completion", {}).get("outcome"),
                    summary=state.get("completion", {}).get("summary"),
                    findings_count=len(state.get("findings", [])),
                    budget=state.get("budget"),
                )
            # Finalize durable trace artifact (OT-02)
            try:
                trace_path, trace_sha256 = trace_writer.finalize()
                vault = EvidenceVault(base_dir=self.artifacts_dir)
                if trace_path.exists():
                    trace_bytes = trace_path.read_text(encoding="utf-8")
                    vault.store_artifact(
                        assessment_id=assessment_id,
                        tool_name="trace_writer",
                        raw_content=trace_bytes,
                        cmd="argus.trace",
                        metadata={
                            "kind": "trace",
                            "tier": "T2",
                            "sha256": trace_sha256,
                            "file_path": str(trace_path),
                        },
                    )
            except Exception:
                logger.warning("Failed to store trace artifact for %s", assessment_id, exc_info=True)
            with self._runner_lock:
                self._active_assessments.discard(assessment_id)
            try:
                self.database.release_job(assessment_id, self.worker_id)
            except Exception:
                logger.warning("Failed to release job lease for %s", assessment_id, exc_info=True)
            terminate_active_processes(assessment_id)
