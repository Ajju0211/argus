"""Assessment lifecycle, SSE telemetry, cancellation, checkpoints, and report endpoints (Spec 06)."""

import asyncio
import hashlib
import json
import logging
import os
import re
import shutil
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4

logger = logging.getLogger(__name__)

# Same-origin cookie set by the Next.js dashboard middleware. `EventSource`
# cannot send custom headers, so the SSE stream authenticates with this cookie
# (or an explicit `api_key` query parameter as a fallback).
API_KEY_COOKIE = "argus_api_key"

import yaml
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from starlette.concurrency import run_in_threadpool

from apps.api.database import TERMINAL_STATUSES
from apps.api.models import (
    AssessmentCreate,
    AssessmentDetail,
    AssessmentSummary,
    AssessmentTarget,
    StatusResponse,
)
from core.evidence.evidence_vault import EvidenceVault
from core.executor.process_runner import terminate_active_processes
from core.reporting.report_generator import ReportGenerator
from core.scope.validator import ScopeValidator
from engine.graph import create_initial_state
from integrations.langfuse import LangfuseTracer
from packages.contracts.findings import Finding, LayerStatus
from core.findings.reproducer import FindingReproducer
from packages.contracts.scope import compute_scope_hash, normalize_scope


def verify_api_key(request: Request) -> str:
    """Authenticates API requests against configured ARGUS_API_KEY (SEC-05)."""
    settings = getattr(request.app.state, "settings", None)
    configured_key = (getattr(settings, "API_KEY", "") or "").strip()
    if not configured_key:
        return "default_operator"

    auth_header = request.headers.get("authorization", "")
    token = ""
    if auth_header.lower().startswith("bearer "):
        token = auth_header[7:].strip()
    elif "x-api-key" in request.headers:
        token = request.headers["x-api-key"].strip()

    if not token:
        # Browser EventSource cannot set Authorization/X-API-Key headers.
        # The dashboard sets this HttpOnly same-origin cookie so the SSE stream
        # (and normal fetches) authenticate transparently.
        token = (request.cookies.get(API_KEY_COOKIE) or "").strip()

    if not token and request.method == "GET" and request.url.path.endswith(
        ("/events", "/stream")
    ):
        # Fallback for non-browser stream clients that cannot set headers or
        # cookies. Restricted to the read-only telemetry endpoints.
        token = (request.query_params.get("api_key") or "").strip()

    if not token or token != configured_key:
        raise HTTPException(
            status_code=401,
            detail="Invalid or missing API authorization token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return "operator"


_SAFE_ID_RE = re.compile(r"^[a-zA-Z0-9_\-]+$")
HTTP_422 = getattr(status, "HTTP_422_UNPROCESSABLE_CONTENT", 422)


router = APIRouter(
    prefix="/api/v1/assessments",
    tags=["assessments"],
    dependencies=[Depends(verify_api_key)],
)


def _summary(record: dict[str, Any], request: Request, tracer: Any | None = None) -> AssessmentDetail:
    state = record.get("state") or {}
    assessment_id = record["id"]
    report_md = record.get("report_path_md")
    report_pdf = record.get("report_path_pdf")
    base = str(request.base_url).rstrip("/")

    target_data = record.get("target") or {}
    if isinstance(target_data, str):
        target = AssessmentTarget(
            type="web" if target_data.startswith(("http://", "https://")) else "network",
            value=target_data,
        )
    elif isinstance(target_data, dict):
        target = AssessmentTarget(
            type=target_data.get("type", "web"),
            value=target_data.get("value") or str(target_data),
        )
    else:
        target = AssessmentTarget(type="web", value=str(target_data))

    objective_data = record.get("objective") or "discover_services"

    findings = state.get("findings", [])
    db = getattr(request.app.state, "db", None)
    if not findings and db:
        findings = db.get_findings(assessment_id) or []
    from core.findings.finding_verifier import deduplicate_findings
    total_findings = len(deduplicate_findings(findings))

    from core.errors import classify_failure, get_recommended_steps

    failure_code = record.get("failure_code")
    failure_message = record.get("failure_message") or record.get("error")
    if not failure_code and (record.get("status") == "FAILED" or record.get("outcome") == "FAILED"):
        candidate = failure_message or state.get("stop_reason")
        if candidate:
            failure_code = classify_failure(candidate)
    rec_steps = get_recommended_steps(failure_code) if failure_code else []

    queue_position = None
    try:
        queue_position = db.queue_position(assessment_id) if db else None
    except Exception:  # noqa: BLE001 - queue metadata is advisory
        queue_position = None

    if tracer is None:
        from integrations.langfuse.tracer import get_langfuse_tracer
        tracer = getattr(request.app.state, "tracer", None) or get_langfuse_tracer()
    lf_trace_id = record.get("langfuse_trace_id") or state.get("langfuse_trace_id")
    lf_session_id = record.get("langfuse_session_id") or state.get("langfuse_session_id")
    lf_url = tracer.get_trace_url(lf_trace_id) if lf_trace_id else None

    return AssessmentDetail(
        id=assessment_id,
        name=record.get("name") or f"Assessment-{target.value}",
        status=record["status"],
        outcome=record.get("outcome"),
        target=target,
        objective=objective_data,
        simulation=record["simulation"],
        execution_mode=record.get("execution_mode") or ("simulation" if record.get("simulation") else "live"),
        summary=record.get("summary"),
        error=record.get("error"),
        failure_code=failure_code,
        failure_message=failure_message,
        recommended_steps=rec_steps,
        created_at=record["created_at"],
        updated_at=record.get("updated_at"),
        completed_at=record.get("completed_at"),
        report_url=(
            f"{base}/api/v1/assessments/{assessment_id}/report?format=md" if report_md else None
        ),
        report_pdf_url=(
            f"{base}/api/v1/assessments/{assessment_id}/report/pdf" if report_pdf else None
        ),
        discovered_assets=state.get("discovered_assets", []),
        discovered_services=state.get("discovered_services", []),
        total_findings=total_findings,
        findings=findings,
        evidence_refs=state.get("evidence_refs", []),
        blocked_actions=state.get("blocked_actions", []),
        telemetry=state.get("telemetry", []),
        budget=state.get("budget", {}),
        is_terminal=record["status"] in TERMINAL_STATUSES,
        is_live=bool(getattr(request.app.state, "runner", None) and request.app.state.runner.is_active(assessment_id))
        or bool(db and db.lease_is_valid(assessment_id)),
        queue_position=queue_position,
        attempts=int(record.get("attempts") or 0),
        resume_from_node=record.get("resume_from_node"),
        assessment_id=assessment_id,
        langfuse_trace_id=lf_trace_id,
        langfuse_session_id=lf_session_id,
        langfuse_configured=tracer.is_enabled,
        langfuse_url=lf_url,
    )


async def _parse_scope(payload: AssessmentCreate) -> tuple[Any, str]:
    from core.scope.interpretation import interpret_natural_language_scope
    from core.scope.natural_language import looks_like_natural_language

    has_prompt = payload.prompt is not None and bool(payload.prompt.strip())
    has_file = payload.file_content is not None and bool(payload.file_content.strip())
    has_yaml_or_scope = bool(
        payload.scope_yaml is not None
        or payload.scope is not None
        or payload.scope_document is not None
    )

    target_val = (
        payload.target.value
        if isinstance(payload.target, AssessmentTarget)
        else (str(payload.target) if payload.target is not None else None)
    )

    if not has_prompt and not has_file and not has_yaml_or_scope and target_val is None:
        raise HTTPException(
            status_code=HTTP_422,
            detail="Provide a prompt, scope document, or target to create an assessment.",
        )

    # 1. Fast path for confirmed scope document with digest
    if payload.scope_digest and payload.scope_document:
        scope = normalize_scope(payload.scope_document)
        scope_raw = yaml.safe_dump(scope.model_dump(mode="json"), sort_keys=True)
        return scope, scope_raw

    # 1b. Fast path if canonical scope_yaml already matches pre-confirmed digest
    if payload.scope_digest and isinstance(payload.scope_yaml, str):
        try:
            candidate_scope = ScopeValidator.parse_yaml_string(payload.scope_yaml)
            if compute_scope_hash(candidate_scope) == payload.scope_digest:
                valid, reason = ScopeValidator.validate_scope_document(candidate_scope)
                if valid:
                    return candidate_scope, payload.scope_yaml
        except Exception:
            pass

    # 2. Strict YAML / JSON scope document path (when explicit structured scope is provided without a prompt)
    if not has_prompt and not has_file and has_yaml_or_scope:
        raw_scope = (
            payload.scope_yaml
            if payload.scope_yaml is not None
            else (payload.scope if payload.scope is not None else payload.scope_document)
        )
        if isinstance(raw_scope, str):
            if not looks_like_natural_language(raw_scope):
                try:
                    scope = ScopeValidator.parse_yaml_string(raw_scope)
                except (ValueError, TypeError, yaml.YAMLError) as exc:
                    raise HTTPException(
                        status_code=HTTP_422,
                        detail=f"Invalid scope document: {exc}",
                    ) from exc
                valid, reason = ScopeValidator.validate_scope_document(scope)
                if not valid:
                    is_expired = "expired" in str(reason).lower()
                    status_code = status.HTTP_400_BAD_REQUEST if is_expired else HTTP_422
                    raise HTTPException(status_code=status_code, detail=f"Scope rejected: {reason}")
                return scope, raw_scope
            # If it DOES look like natural language, fall through to AI interpretation
        elif isinstance(raw_scope, dict):
            try:
                scope = normalize_scope(raw_scope)
            except Exception as exc:
                raise HTTPException(
                    status_code=HTTP_422,
                    detail=f"Invalid scope document: {exc}",
                ) from exc
            valid, reason = ScopeValidator.validate_scope_document(scope)
            if not valid:
                is_expired = "expired" in str(reason).lower()
                status_code = status.HTTP_400_BAD_REQUEST if is_expired else HTTP_422
                raise HTTPException(status_code=status_code, detail=f"Scope rejected: {reason}")
            scope_raw = yaml.safe_dump(scope.model_dump(mode="json"), sort_keys=True)
            return scope, scope_raw

    # 3. AI Scope interpretation for all prompts, uploaded files, targets, and prose scope_yamls
    use_ai = getattr(payload, "use_ai", True)
    raw_text = (
        payload.prompt
        if has_prompt
        else (
            payload.file_content
            if has_file
            else (
                payload.scope_yaml
                if payload.scope_yaml is not None
                else (
                    payload.scope
                    if isinstance(payload.scope, str)
                    else (f"Assess target {target_val}" if target_val else "")
                )
            )
        )
    )

    if use_ai and raw_text and raw_text.strip():
        try:
            ai_result = await interpret_natural_language_scope(
                raw_text,
                filename=payload.filename,
                ports=payload.ports,
                target=target_val,
            )
            if ai_result.is_valid and ai_result.scope_document:
                scope = ai_result.scope_document
                scope_raw = ai_result.normalized_yaml or yaml.safe_dump(
                    scope.model_dump(mode="json"), sort_keys=True
                )
                return scope, scope_raw
            if not ai_result.is_valid and ai_result.errors:
                is_expired = any("expired" in str(e).lower() for e in ai_result.errors)
                status_code = status.HTTP_400_BAD_REQUEST if is_expired else HTTP_422
                raise HTTPException(
                    status_code=status_code,
                    detail=f"Scope rejected: {'; '.join(ai_result.errors)}",
                )
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning("AI scope interpretation encountered an error; falling back to deterministic: %s", exc)

    # 4. Fallback deterministic parsing
    if target_val:
        scope = ScopeValidator.derive_autonomous_scope(target_val, ports=payload.ports)
        scope_raw = yaml.safe_dump(scope.model_dump(mode="json"), sort_keys=True)
        return scope, scope_raw

    raise HTTPException(
        status_code=HTTP_422,
        detail="Could not resolve a valid scope from the provided prompt or target.",
    )


def _queue_mode(request: Request) -> str:
    return str(getattr(request.app.state, "queue_mode", "inline")).lower()


def _uses_worker_queue(request: Request) -> bool:
    """True when the API enqueues work for the dedicated worker process."""
    return _queue_mode(request) == "worker"


def _job_is_live(request: Request, assessment_id: str, record: dict[str, Any]) -> bool:
    """True when a background thread/worker is actually executing this run."""
    if record.get("status") != "RUNNING":
        return False
    runner = getattr(request.app.state, "runner", None)
    if runner is not None and runner.is_active(assessment_id):
        return True
    return request.app.state.db.lease_is_valid(assessment_id)


def _enqueue_assessment(
    request: Request,
    assessment_id: str,
    *,
    reason: str,
    resume_node: str | None = None,
) -> None:
    """Place an assessment on the durable worker queue."""
    database = request.app.state.db
    database.enqueue(assessment_id, resume_node=resume_node)
    database.append_event(
        assessment_id,
        "assessment_queued",
        data={
            "reason": reason,
            "queue": "durable-sqlite",
            "mode": "worker",
            "resume_from_node": resume_node,
        },
    )


@router.post("", status_code=status.HTTP_201_CREATED, response_model=AssessmentDetail)
async def create_assessment(payload: AssessmentCreate, request: Request) -> AssessmentDetail:
    """Create assessment & validate scope (Spec 06 / Spec 12). Stages as READY or auto-launches."""
    app = request.app
    settings = app.state.settings
    if payload.execution_mode is not None:
        simulation = (payload.execution_mode.lower() == "simulation")
    else:
        simulation = (
            payload.simulation if payload.simulation is not None else app.state.simulation_default
        )

    if simulation:
        from core.config import is_simulation_allowed

        # LE-01: Production environment strictly rejects simulation under all conditions
        if (settings and getattr(settings, "ENV", "").lower() == "production") or os.getenv("ARGUS_ENV", "").lower() == "production":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
                detail="Simulation mode is rejected in production environment (ARGUS_ENV=production). Set ARGUS_EXECUTION_MODE=live.",
            )

        if not is_simulation_allowed(settings):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "Simulation mode is disabled. It can only be enabled in test environments "
                    "or when ARGUS_DEV_MODE=true is set."
                ),
            )
    else:
        from core.config import validate_live_assessment_config

        is_valid, err_msg = validate_live_assessment_config(settings)
        if not is_valid:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=err_msg,
            )

    scope, scope_raw = await _parse_scope(payload)
    assessment_id = f"asm-{uuid4().hex[:12]}"
    scope_hash = compute_scope_hash(scope)

    if payload.require_confirmation:
        if payload.auto_confirm and not payload.scope_digest:
            payload.scope_digest = scope_hash
        if not payload.scope_digest:
            raise HTTPException(
                status_code=HTTP_422,
                detail=(
                    "A confirmed scope digest is required. Parse the scope, review the "
                    "read-back, and send the scope digest back."
                ),
            )
        if payload.scope_digest != scope_hash:
            raise HTTPException(
                status_code=HTTP_422,
                detail=(
                    "Scope digest mismatch: the scope changed after it was read back. "
                    "Re-parse the scope and confirm the current digest."
                ),
            )
        if "objective" not in payload.model_fields_set and not getattr(scope, "objective", None):
            raise HTTPException(
                status_code=HTTP_422,
                detail="An objective choice is required before the assessment can be created.",
            )

    if payload.target is None:
        first_host = (
            scope.targets.allowed_hosts[0]
            if scope.targets.allowed_hosts
            else (scope.targets.allowed_subnets[0] if scope.targets.allowed_subnets else None)
        )
        if first_host is None:
            raise HTTPException(
                status_code=HTTP_422,
                detail="Scope authorizes no host or subnet to use as the assessment target.",
            )
        first_port = scope.ports.allowed_ports[0] if scope.ports.allowed_ports else None
        if "/" in first_host:
            target = {"type": "network", "value": first_host}
        else:
            scheme = "https" if first_port == 443 else "http"
            target_value = f"{scheme}://{first_host}" + (f":{first_port}" if first_port else "")
            target = {"type": "web", "value": target_value}
    elif isinstance(payload.target, AssessmentTarget):
        target = payload.target.model_dump(mode="json")
    else:
        target_str = str(payload.target)
        target_type = "web" if target_str.startswith(("http://", "https://")) else "network"
        target = {"type": target_type, "value": target_str}

    database = app.state.db
    # The durable worker only claims rows in the QUEUED state. In inline mode
    # the row must therefore start as READY so a background worker cannot win
    # the race with the API's own atomic claim in runner.launch().
    initial_status = (
        "QUEUED" if (payload.auto_start and _uses_worker_queue(request)) else "READY"
    )
    obj_data = (
        payload.objective
        if isinstance(payload.objective, (str, dict))
        else {"type": "discover_services"}
    )

    tracer = LangfuseTracer()
    lf_trace_id = None
    lf_session_id = None
    if tracer.is_enabled:
        lf_session_id = assessment_id
        try:
            lf_trace_id = tracer.client.create_trace_id()
        except Exception:  # noqa: BLE001 - tracing must not block assessment creation
            lf_trace_id = None

    database.create(
        assessment_id,
        name=payload.name or f"Assessment-{target.get('value')}",
        status=initial_status,
        target=target,
        objective=obj_data,
        scope=scope.model_dump(mode="json"),
        scope_raw=scope_raw,
        simulation=simulation,
        execution_mode="simulation" if simulation else "live",
        max_iterations=payload.max_iterations,
        langfuse_trace_id=lf_trace_id,
        langfuse_session_id=lf_session_id,
    )
    database.append_event(
        assessment_id,
        "assessment_created",
        data={
            "target": target,
            "objective": obj_data,
            "simulation": simulation,
            "execution_mode": "simulation" if simulation else "live",
            "max_iterations": payload.max_iterations,
            "status": initial_status,
            "scope_hash": scope_hash,
        },
    )

    # Spec 12 Pre-Flight Invariant: commit scope_confirmed audit event on auto_confirm or auto_start
    if payload.auto_confirm or payload.auto_start:
        confirmed_by = (
            "cli_flag_auto_confirm" if payload.auto_confirm else "auto_start_implicit"
        )
        database.append_event(
            assessment_id,
            "scope_confirmed",
            data={
                "confirmed_at": datetime.now(UTC).isoformat(),
                "confirmed_by": confirmed_by,
                "scope_hash": scope_hash,
                "auto_confirm": payload.auto_confirm,
            },
        )

    if payload.auto_start:
        if _uses_worker_queue(request):
            _enqueue_assessment(request, assessment_id, reason="auto_start")
        else:
            app.state.runner.launch(
                assessment_id,
                scope=scope,
                scope_raw=scope_raw,
                target=target,
                objective=obj_data if isinstance(obj_data, dict) else {"type": str(obj_data)},
                simulation=simulation,
                max_iterations=payload.max_iterations,
            )

    record = database.get(assessment_id)
    assert record is not None
    return _summary(record, request)


@router.get("", response_model=list[AssessmentSummary])
def list_assessments(request: Request, limit: int = 20) -> list[AssessmentSummary]:
    """Return the most recent assessments for the dashboard."""
    records = request.app.state.db.list_recent(limit=max(1, min(limit, 100)))
    from integrations.langfuse.tracer import get_langfuse_tracer
    tracer = getattr(request.app.state, "tracer", None) or get_langfuse_tracer()
    return [_summary(record, request, tracer=tracer) for record in records]


@router.get("/{assessment_id}", response_model=AssessmentDetail)
def get_assessment(assessment_id: str, request: Request) -> AssessmentDetail:
    """Fetch current assessment state and summary."""
    record = request.app.state.db.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    return _summary(record, request)


@router.delete("/{assessment_id}", response_model=StatusResponse)
def delete_assessment(assessment_id: str, request: Request) -> StatusResponse:
    """Permanently delete an assessment, its evidence artifacts, and all related records."""
    if not _SAFE_ID_RE.match(assessment_id):
        raise HTTPException(status_code=400, detail="Invalid assessment_id")

    app = request.app
    database = app.state.db
    record = database.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    # Stop active work first so the worker cannot write after the hard delete.
    if record["status"] not in TERMINAL_STATUSES:
        database.request_cancel(assessment_id)
        terminate_active_processes(assessment_id)
        if record["status"] == "QUEUED":
            database.update_assessment(
                assessment_id, status="CANCELLED", completed_at=datetime.now(UTC).isoformat()
            )
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline:
            live_record = database.get(assessment_id) or record
            if not _job_is_live(request, assessment_id, live_record):
                break
            time.sleep(0.1)
        live_record = database.get(assessment_id) or record
        if _job_is_live(request, assessment_id, live_record):
            raise HTTPException(
                status_code=409,
                detail=(
                    "Assessment cancellation is still in progress. "
                    "Please retry deletion in a moment."
                ),
            )

    artifacts_dir = Path(app.state.artifacts_dir).resolve()
    assessment_dir = (artifacts_dir / assessment_id).resolve()
    if not assessment_dir.is_relative_to(artifacts_dir):
        raise HTTPException(status_code=400, detail="Invalid assessment artifact path")

    if not database.delete_assessment(assessment_id):
        raise HTTPException(status_code=404, detail="Assessment not found")

    if assessment_dir.is_dir():
        shutil.rmtree(assessment_dir)

    return StatusResponse(status="DELETED")


@router.post("/{assessment_id}/confirm", response_model=StatusResponse)
def confirm_scope(
    assessment_id: str, request: Request, payload: dict[str, Any] | None = None
) -> StatusResponse:
    """Pre-flight operator authorization confirming the parsed scope (Spec 12)."""
    app = request.app
    database = app.state.db
    record = database.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    scope = normalize_scope(record["scope"])
    is_valid, reason = ScopeValidator.validate_scope_document(scope)
    if not is_valid:
        raise HTTPException(status_code=422, detail=f"Cannot confirm invalid scope: {reason}")

    scope_hash = compute_scope_hash(scope)
    operator = (payload or {}).get("confirmed_by") or "operator"
    database.append_event(
        assessment_id,
        "scope_confirmed",
        data={
            "confirmed_at": datetime.now(UTC).isoformat(),
            "confirmed_by": operator,
            "scope_hash": scope_hash,
        },
    )
    database.update_assessment(assessment_id, status="READY")
    return StatusResponse(status="READY")


@router.post("/{assessment_id}/start", response_model=StatusResponse)
def start_assessment(assessment_id: str, request: Request) -> StatusResponse:
    """Launch LangGraph agent runner from READY or QUEUED state (Spec 06)."""
    app = request.app
    database = app.state.db
    record = database.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    status_val = record["status"]
    if status_val == "RUNNING" and _job_is_live(request, assessment_id, record):
        return StatusResponse(status="RUNNING")
    if status_val == "RUNNING":
        # Stale RUNNING row left behind by a dead worker: re-enqueue from checkpoint.
        logger.warning("Re-enqueuing stale RUNNING assessment %s", assessment_id)
    if status_val in TERMINAL_STATUSES:
        raise HTTPException(status_code=400, detail="Cannot start a completed assessment")

    scope = normalize_scope(record["scope"])
    is_valid, reason = ScopeValidator.validate_scope_document(scope)
    if not is_valid:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot start assessment: {reason}",
        )

    scope_hash = compute_scope_hash(scope)
    database.append_event(
        assessment_id,
        "scope_confirmed",
        data={
            "confirmed_at": datetime.now(UTC).isoformat(),
            "confirmed_by": "operator",
            "scope_hash": scope_hash,
        },
    )

    target = record["target"]
    objective = record["objective"]
    obj_dict = objective if isinstance(objective, dict) else {"type": str(objective)}

    database.clear_pause(assessment_id)
    database.clear_cancel(assessment_id)

    if _uses_worker_queue(request):
        _enqueue_assessment(request, assessment_id, reason="manual_start")
    else:
        # launch() claims the row atomically; a background worker cannot pick
        # the same assessment up while this run is executing.
        started = app.state.runner.launch(
            assessment_id,
            scope=scope,
            scope_raw=record["scope_raw"],
            target=target,
            objective=obj_dict,
            simulation=record["simulation"],
            max_iterations=record["max_iterations"],
        )
        if not started:
            raise HTTPException(
                status_code=409,
                detail="Assessment is already being executed by another runner.",
            )
    return StatusResponse(status="QUEUED" if _uses_worker_queue(request) else "RUNNING")


@router.post("/{assessment_id}/pause", response_model=StatusResponse)
def pause_assessment(assessment_id: str, request: Request) -> StatusResponse:
    """Pause active execution cleanly at the next safe node boundary (Spec 06)."""
    database = request.app.state.db
    record = database.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    if record["status"] == "PAUSED":
        return StatusResponse(status="PAUSED")
    if record["status"] in TERMINAL_STATUSES:
        raise HTTPException(status_code=400, detail="Cannot pause a finished assessment")

    database.request_pause(assessment_id)
    database.release_job(assessment_id)

    current = database.get(assessment_id) or record
    if current["status"] in {"QUEUED", "READY"}:
        database.update_assessment(assessment_id, status="PAUSED")
        database.append_event(
            assessment_id,
            "assessment_paused",
            data={"message": "Queued assessment paused before execution."},
        )
        return StatusResponse(status="PAUSED")

    # Ensure a checkpoint is immediately available
    checkpoint = database.get_latest_checkpoint(assessment_id)
    if checkpoint is None:
        state = current.get("state")
        if not state:
            scope = normalize_scope(current["scope"])
            target = current["target"]
            objective = current["objective"]
            state = dict(
                create_initial_state(
                    assessment_id=assessment_id,
                    target=target,
                    objective=objective
                    if isinstance(objective, dict)
                    else {"type": str(objective)},
                    scope=scope,
                    scope_yaml_raw=current["scope_raw"],
                    max_iterations=current["max_iterations"],
                )
            )
        checkpoint_id = f"chk-{uuid4().hex[:12]}"
        checkpoint_blob = json.dumps(state, default=str).encode("utf-8")
        database.save_checkpoint(
            checkpoint_id=checkpoint_id,
            assessment_id=assessment_id,
            thread_id=f"thread-{assessment_id}",
            checkpoint_blob=checkpoint_blob,
        )
        database.update_assessment(
            assessment_id,
            status="PAUSED",
            state_json=json.dumps(state, default=str),
        )
        database.append_event(
            assessment_id,
            "assessment_paused",
            data={"checkpoint_id": checkpoint_id},
        )
    else:
        database.update_assessment(assessment_id, status="PAUSED")

    return StatusResponse(status="PAUSED")


@router.post("/{assessment_id}/resume", response_model=StatusResponse)
def resume_assessment(assessment_id: str, request: Request) -> StatusResponse:
    """Resume execution from latest saved checkpoint for PAUSED or FAILED runs (Item 3)."""
    app = request.app
    database = app.state.db
    record = database.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    rec_status = record["status"]
    if rec_status == "RUNNING":
        if _job_is_live(request, assessment_id, record):
            return StatusResponse(status="RUNNING")
        logger.warning("Re-enqueuing stale RUNNING assessment %s on resume", assessment_id)
        # The row is no longer owned by a live executor. Reset it to a
        # claimable state so runner.launch() can take the atomic claim.
        database.update_assessment(
            assessment_id,
            status="PAUSED",
            worker_id=None,
            lease_expires_at=None,
            heartbeat_at=None,
        )
    elif rec_status == "FAILED":
        from core.errors import RESUMABLE_FAILURE_CODES, classify_failure

        failure_code = record.get("failure_code")
        if not failure_code:
            failure_code = classify_failure(
                record.get("error") or record.get("summary") or ""
            )

        checkpoint = database.get_latest_checkpoint(assessment_id)
        if failure_code not in RESUMABLE_FAILURE_CODES and checkpoint is None:
            raise HTTPException(
                status_code=400,
                detail=f"Cannot resume failed assessment: failure code '{failure_code}' is not resumable and no checkpoint exists.",
            )
    elif rec_status in {"PAUSED", "READY"}:
        pass
    elif rec_status in TERMINAL_STATUSES:
        raise HTTPException(status_code=400, detail="Cannot resume a finished assessment")
    else:
        raise HTTPException(
            status_code=400,
            detail="Only paused, ready, or failed resumable assessments can be resumed",
        )

    database.clear_pause(assessment_id)
    database.clear_cancel(assessment_id)

    checkpoint = database.get_latest_checkpoint(assessment_id)
    checkpoint_state = None
    if checkpoint:
        try:
            chk_payload = json.loads(checkpoint["checkpoint_blob"].decode("utf-8"))
            if isinstance(chk_payload, dict) and "state" in chk_payload:
                checkpoint_state = chk_payload["state"]
            else:
                checkpoint_state = chk_payload
        except Exception:  # noqa: BLE001
            checkpoint_state = record.get("state")
    else:
        checkpoint_state = record.get("state")

    if isinstance(checkpoint_state, str):
        try:
            checkpoint_state = json.loads(checkpoint_state)
        except Exception:  # noqa: BLE001 - corrupt state falls back to a fresh resume
            checkpoint_state = None

    if isinstance(checkpoint_state, dict):
        checkpoint_state["status"] = "RUNNING"
        checkpoint_state["stop_reason"] = None
        if isinstance(checkpoint_state.get("completion"), dict):
            checkpoint_state["completion"]["is_completed"] = False
            checkpoint_state["completion"]["outcome"] = "IN_PROGRESS"

    scope = normalize_scope(record["scope"])
    is_valid, reason = ScopeValidator.validate_scope_document(scope)
    if not is_valid:
        raise HTTPException(
            status_code=400,
            detail=f"Cannot resume assessment: {reason}",
        )

    # Verify scope hash consistency between frozen record/checkpoint and current scope
    current_scope_hash = compute_scope_hash(scope)
    current_raw_hash = hashlib.sha256(record.get("scope_raw", "").encode("utf-8")).hexdigest()
    frozen_scope_hash = None
    if isinstance(checkpoint_state, dict):
        frozen_scope_hash = (
            checkpoint_state.get("scope_snapshot_hash") or checkpoint_state.get("scope_hash")
        )
    if not frozen_scope_hash:
        events = database.get_events(assessment_id)
        for ev in events:
            data = ev.get("data") or {}
            if data.get("scope_hash"):
                frozen_scope_hash = data.get("scope_hash")
                break

    if frozen_scope_hash:
        frozen_clean = str(frozen_scope_hash).strip()
        frozen_hex = frozen_clean.replace("sha256:", "")
        valid_hashes = {
            current_scope_hash,
            current_scope_hash.replace("sha256:", ""),
            current_raw_hash,
            f"sha256:{current_raw_hash}",
        }
        if frozen_clean not in valid_hashes and frozen_hex not in valid_hashes:
            raise HTTPException(
                status_code=400,
                detail=f"Scope hash mismatch: frozen scope hash '{frozen_scope_hash}' does not match current authorized scope.",
            )

    target = record["target"]
    objective = record["objective"]
    obj_dict = objective if isinstance(objective, dict) else {"type": str(objective)}

    resumed_iter = 0
    if isinstance(checkpoint_state, dict):
        resumed_iter = checkpoint_state.get("budget", {}).get("iterations_used", 0)

    resume_node = record.get("resume_from_node")
    if not resume_node and isinstance(checkpoint_state, dict):
        if checkpoint_state.get("findings") or checkpoint_state.get("action_history"):
            resume_node = "plan_action"
        elif checkpoint_state.get("discovered_services") or checkpoint_state.get("discovered_assets"):
            resume_node = "normalize_observations"

    database.append_event(
        assessment_id,
        "assessment_resumed",
        data={
            "checkpoint_id": checkpoint["id"] if checkpoint else None,
            "resumed_iteration": resumed_iter,
            "resumed_from_node": resume_node,
            "scope_hash": current_scope_hash,
            "timestamp": datetime.now(UTC).isoformat(),
        },
    )

    database.update_assessment(
        assessment_id,
        error=None,
        failure_code=None,
        failure_message=None,
    )

    if _uses_worker_queue(request):
        database.update_assessment(assessment_id, status="QUEUED")
        _enqueue_assessment(
            request, assessment_id, reason="resume", resume_node=resume_node
        )
        return StatusResponse(status="QUEUED")

    # launch() claims the row atomically (PAUSED/FAILED/QUEUED -> RUNNING), so
    # a background worker cannot pick up the same assessment concurrently.
    started = app.state.runner.launch(
        assessment_id,
        scope=scope,
        scope_raw=record["scope_raw"],
        target=target,
        objective=obj_dict,
        simulation=record["simulation"],
        max_iterations=record["max_iterations"],
        initial_state=checkpoint_state,
        resume_from_node=resume_node,
    )
    if not started:
        raise HTTPException(
            status_code=409,
            detail="Assessment is already being executed by another runner.",
        )
    return StatusResponse(status="RUNNING")


@router.post("/{assessment_id}/cancel", response_model=StatusResponse)
def cancel_assessment(assessment_id: str, request: Request) -> StatusResponse:
    """Gracefully request cancellation at the next safe boundary."""
    database = request.app.state.db
    record = database.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")
    if record["status"] in TERMINAL_STATUSES:
        return StatusResponse(status="CANCELLED")

    database.request_cancel(assessment_id)
    terminate_active_processes(assessment_id)
    database.release_job(assessment_id)

    now_iso = datetime.now(UTC).isoformat()
    summary_text = (
        "Assessment cancelled while paused."
        if record["status"] == "PAUSED"
        else "Assessment cancelled before execution."
        if record["status"] in {"QUEUED", "READY"}
        else "Assessment cancelled by user request."
    )
    database.update_assessment(
        assessment_id,
        status="CANCELLED",
        outcome="CANCELLED",
        summary=summary_text,
        completed_at=now_iso,
    )
    database.append_event(
        assessment_id,
        "cancel_requested",
        data={"message": "Cancellation requested by user. Active tool processes terminated."},
    )
    database.append_event(
        assessment_id,
        "assessment_completed",
        data={
            "status": "CANCELLED",
            "outcome": "CANCELLED",
            "summary": summary_text,
        },
    )
    return StatusResponse(status="CANCELLED")


@router.get("/{assessment_id}/events")
@router.get("/{assessment_id}/stream")
async def stream_assessment_events(assessment_id: str, request: Request) -> StreamingResponse:
    """Server-Sent Events stream of node transitions, findings, and telemetry."""
    database = request.app.state.db
    record = await run_in_threadpool(database.get, assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    try:
        last_event_id = int(request.headers.get("last-event-id", "0") or "0")
    except ValueError:
        last_event_id = 0
    # Browsers resend Last-Event-ID automatically, but an explicit query
    # parameter lets a fresh client (or a REST replay) resume from a cursor.
    query_cursor = request.query_params.get("last_event_id")
    if query_cursor:
        try:
            last_event_id = max(last_event_id, int(query_cursor))
        except ValueError:
            pass

    async def event_generator() -> Any:
        cursor = last_event_id
        idle_ticks = 0
        backlog_total = await run_in_threadpool(
            database.count_events_after, assessment_id, cursor
        )
        replaying = backlog_total > 0
        replayed = 0
        if replaying:
            yield (
                "event: replay_started\n"
                f"data: {json.dumps({'count': backlog_total, 'cursor': cursor})}\n\n"
            )

        while True:
            events = await run_in_threadpool(
                database.events_after, assessment_id, cursor, 500
            )
            for index, event in enumerate(events):
                cursor = event["id"]
                event_data = event.get("data")
                payload_obj: dict[str, Any] = (
                    dict(event_data) if isinstance(event_data, dict) else {"value": event_data}
                )
                # Enrich every event with routing/telemetry metadata so the
                # dashboard can show the exact pipeline step and event time.
                payload_obj.setdefault("node", event["node"])
                payload_obj.setdefault("timestamp", event["created_at"])
                payload_obj.setdefault("event_id", event["id"])
                payload = json.dumps(payload_obj, default=str)
                yield f"id: {cursor}\nevent: {event['event_type']}\ndata: {payload}\n\n"

                if replaying:
                    replayed += 1
                    # Pace the backlog so a returning client sees a stream
                    # rather than an instant dump of the whole history.
                    if index and index % 25 == 0:
                        await asyncio.sleep(0.05)

            if replaying and len(events) < 500:
                replaying = False
                yield (
                    "event: replay_complete\n"
                    f"data: {json.dumps({'replayed': replayed})}\n\n"
                )

            current = await run_in_threadpool(database.get, assessment_id)
            if current is None:
                break
            if current["status"] in TERMINAL_STATUSES and not events:
                yield f"event: stream_closed\ndata: {json.dumps({'status': current['status'], 'is_terminal': True})}\n\n"
                break
            if await request.is_disconnected():
                break
            idle_ticks += 1
            if idle_ticks >= 10:
                idle_ticks = 0
                yield ": heartbeat\n\n"
            await asyncio.sleep(0.5)

    from typing import cast
    return StreamingResponse(
        cast(Any, event_generator()),
        media_type="text/event-stream",
        headers={
            # `no-transform` is load-bearing: compression middlewares (including
            # Next.js, which proxies this endpoint) buffer a gzip stream until
            # it closes, so the browser would only see the whole backlog at the
            # end of the run instead of live events. It also keeps every other
            # intermediary (nginx, CDNs) from re-encoding the stream.
            "Cache-Control": "no-cache, no-transform",
            "Connection": "keep-alive",
            # nginx-specific: disable response buffering for this stream.
            "X-Accel-Buffering": "no",
        },
    )


@router.get("/{assessment_id}/findings", response_model=list[Finding])
def get_assessment_findings(assessment_id: str, request: Request) -> list[Finding]:
    """List findings & evidence links (Spec 06)."""
    database = request.app.state.db
    record = database.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    raw_findings = database.get_findings(assessment_id)
    if not raw_findings:
        state = record.get("state") or {}
        raw_findings = state.get("findings", [])
    from core.findings.finding_verifier import deduplicate_findings
    raw_findings = deduplicate_findings(raw_findings)

    results: list[Finding] = []
    for f in raw_findings:
        try:
            results.append(Finding.model_validate(f))
        except Exception as exc:  # noqa: BLE001
            logger.debug("Failed to validate finding model: %s", exc)
            continue
    return results


@router.post("/{assessment_id}/findings/{finding_id}/retest")
def retest_finding(
    assessment_id: str,
    finding_id: str,
    request: Request,
) -> dict[str, Any]:
    """Re-runs reproducer to verify whether an identified flaw has been remediated (RP-05)."""
    if not _SAFE_ID_RE.match(assessment_id):
        raise HTTPException(status_code=400, detail="Invalid assessment_id")

    database = request.app.state.db
    record = database.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    findings = database.get_findings(assessment_id)
    if not findings:
        state = record.get("state") or {}
        findings = state.get("findings", [])

    target_finding = next((f for f in findings if f.get("finding_id") == finding_id or f.get("id") == finding_id), None)
    if not target_finding:
        raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")

    # Load scope from original assessment record (RP-05 policy)
    scope_yaml = record.get("scope_yaml") or ""
    scope = None
    if scope_yaml:
        try:
            scope = ScopeValidator.parse_yaml(scope_yaml)
        except Exception:
            pass

    artifacts_dir = Path(request.app.state.artifacts_dir).resolve()
    vault = EvidenceVault(base_dir=artifacts_dir)
    reproducer = FindingReproducer(scope=scope, evidence_vault=vault)

    # Derive target URL from retest_command, reproduction_steps, or affected_asset
    retest_cmd = target_finding.get("retest_command") or target_finding.get("reproduction_steps") or ""
    url_match = re.search(r"https?://[^\s\"\']+", retest_cmd)
    if url_match:
        target_url = url_match.group(0)
    else:
        asset = str(target_finding.get("affected_asset", "")).strip()
        target_url = asset if asset.startswith(("http://", "https://")) else f"http://{asset}"

    title_lower = str(target_finding.get("title", "")).lower()
    if "path traversal" in title_lower or "traversal" in title_lower or "cwe-22" in title_lower:
        claim_type = "path_traversal"
    elif "command injection" in title_lower or "rce" in title_lower or "cwe-78" in title_lower:
        claim_type = "command_injection"
    elif "xss" in title_lower or "cross-site scripting" in title_lower or "cwe-79" in title_lower:
        claim_type = "xss"
    elif "sql injection" in title_lower or "sqli" in title_lower or "cwe-89" in title_lower:
        claim_type = "sql_injection"
    else:
        claim_type = "generic_http"

    repro_res = reproducer.reproduce(
        claim_type=claim_type,
        target_url=target_url,
        assessment_id=assessment_id,
    )

    if repro_res.success:
        result = "STILL_VULNERABLE"
        reason = "Vulnerability still actively reproducible with verified evidence"
    elif repro_res.status == LayerStatus.FAILED and "policy gate denied" in (repro_res.reason or "").lower():
        result = "UNVERIFIABLE"
        reason = repro_res.reason or "Retest blocked by scope policy"
    else:
        result = "REMEDIATED"
        reason = f"Vulnerability remediation verified: {repro_res.reason or 'Probe failed to reproduce defect'}"
        # Update finding confidence to REMEDIATED in database
        target_finding["confidence"] = "REMEDIATED"
        target_finding["remediated_at"] = datetime.now(UTC).isoformat()
        database.save_finding(assessment_id, target_finding)

    retest_record = {
        "retest_id": f"ret-{uuid4().hex[:8]}",
        "assessment_id": assessment_id,
        "finding_id": finding_id,
        "result": result,
        "evidence_id": repro_res.evidence_id,
        "tested_at": datetime.now(UTC).isoformat(),
        "reason": reason,
    }
    database.save_retest(assessment_id, retest_record)
    return retest_record


@router.get("/{assessment_id}/evidence/{evidence_id}")
def download_evidence(
    assessment_id: str,
    evidence_id: str,
    request: Request,
    meta: bool = Query(False, description="Return JSON metadata with raw payload"),
) -> Response:
    """Download raw artifact file securely (Spec 06). Supports ?meta=true for rich JSON verification data."""
    if not _SAFE_ID_RE.match(assessment_id) or not _SAFE_ID_RE.match(evidence_id):
        raise HTTPException(status_code=400, detail="Invalid assessment_id or evidence_id")

    database = request.app.state.db
    record = database.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    artifacts_dir = Path(request.app.state.artifacts_dir).resolve()
    vault = EvidenceVault(base_dir=artifacts_dir)
    try:
        content = vault.read_artifact_content(assessment_id, evidence_id)
        artifact = vault.get_artifact(assessment_id, evidence_id)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if content is None:
        raise HTTPException(
            status_code=404,
            detail=f"Evidence artifact '{evidence_id}' not found for assessment '{assessment_id}'",
        )

    headers = {
        "X-Argus-Sha256": artifact.sha256 if artifact else "",
        "X-Argus-Tool": artifact.tool_name if artifact else "unknown",
        "X-Argus-Command": (artifact.command_executed or "") if artifact else "",
    }

    if meta or request.headers.get("accept") == "application/json":
        data = artifact.model_dump(mode="json") if artifact else {
            "evidence_id": evidence_id,
            "assessment_id": assessment_id,
            "sha256": "",
            "tool_name": "unknown",
        }
        data["content"] = content
        return JSONResponse(data, headers=headers)

    return PlainTextResponse(content, media_type="text/plain", headers=headers)


@router.get("/{assessment_id}/trace")
def download_trace(assessment_id: str, request: Request) -> Any:
    """Download durable JSONL execution trace artifact (OT-02)."""
    if not _SAFE_ID_RE.match(assessment_id):
        raise HTTPException(status_code=400, detail="Invalid assessment_id")
    database = request.app.state.db
    record = database.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    artifacts_dir = Path(request.app.state.artifacts_dir).resolve()
    trace_path = artifacts_dir / assessment_id / "trace.jsonl"
    if trace_path.exists():
        return FileResponse(
            path=str(trace_path),
            media_type="application/x-ndjson",
            filename=f"trace-{assessment_id}.jsonl",
        )

    # Fallback to DB events if trace.jsonl file on disk is not present
    events = database.get_events(assessment_id)
    if not events:
        raise HTTPException(status_code=404, detail="Trace artifact not found")
    lines = [json.dumps(ev, default=str) for ev in events]
    return PlainTextResponse(
        content="\n".join(lines) + "\n",
        media_type="application/x-ndjson",
        headers={"Content-Disposition": f'attachment; filename="trace-{assessment_id}.jsonl"'},
    )


@router.get("/{assessment_id}/report")
def download_report(
    assessment_id: str,
    request: Request,
    format: str | None = Query(default=None),
) -> Any:
    """Retrieve Markdown report as JSON, file, HTML, or PDF (Spec 06)."""
    record = request.app.state.db.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    artifacts_dir = Path(request.app.state.artifacts_dir).resolve()

    def _safe(path_value: str | None) -> Path | None:
        if not path_value:
            return None
        candidate = Path(path_value).resolve()
        if not candidate.is_relative_to(artifacts_dir) or not candidate.exists():
            return None
        return candidate

    accept_header = request.headers.get("accept", "")
    report_format = (format or ("json" if "application/json" in accept_header else "md")).lower()

    if report_format == "json":
        md_text = record.get("report_markdown")
        if not md_text:
            path = _safe(record.get("report_path_md"))
            if path and path.exists():
                md_text = path.read_text(encoding="utf-8")
        if not md_text:
            raise HTTPException(status_code=404, detail="Markdown report not ready")
        return {"markdown": md_text}

    if report_format == "md":
        path = _safe(record.get("report_path_md"))
        if path is None:
            raise HTTPException(status_code=404, detail="Markdown report not ready")
        return FileResponse(path, media_type="text/markdown", filename=f"{assessment_id}-report.md")

    if report_format == "pdf":
        path = _safe(record.get("report_path_pdf"))
        if path is None:
            raise HTTPException(status_code=404, detail="PDF report not ready")
        return FileResponse(
            path, media_type="application/pdf", filename=f"{assessment_id}-report.pdf"
        )

    if report_format == "html":
        state = record.get("state") or {}
        if not state:
            raise HTTPException(status_code=404, detail="Assessment state not ready")
        html = ReportGenerator().generate_html_report(
            state,
            scope=normalize_scope(record["scope"]),
            evidence_vault=None,
            simulation_mode=record["simulation"],
        )
        return HTMLResponse(html)

    raise HTTPException(
        status_code=400, detail="Unsupported report format. Use json, md, pdf, or html."
    )


@router.get("/{assessment_id}/report/pdf")
def download_report_pdf(assessment_id: str, request: Request) -> FileResponse:
    """Download client-ready PDF directly (Spec 06)."""
    record = request.app.state.db.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    artifacts_dir = Path(request.app.state.artifacts_dir).resolve()
    path_value = record.get("report_path_pdf")
    if not path_value:
        raise HTTPException(status_code=404, detail="PDF report not ready")

    candidate = Path(path_value).resolve()
    if not candidate.is_relative_to(artifacts_dir) or not candidate.exists():
        raise HTTPException(status_code=404, detail="PDF report not ready on disk")

    return FileResponse(
        candidate, media_type="application/pdf", filename=f"{assessment_id}-report.pdf"
    )


@router.get("/{assessment_id}/proof")
def download_proof_capsule(
    assessment_id: str,
    request: Request,
    finding_id: str = "",
) -> FileResponse:
    """Generates and downloads a self-contained .argusproof Proof Capsule (Spec 11)."""
    record = request.app.state.db.get(assessment_id)
    if record is None:
        raise HTTPException(status_code=404, detail="Assessment not found")

    artifacts_dir = Path(request.app.state.artifacts_dir).resolve()
    assessment_artifacts_dir = artifacts_dir / assessment_id

    # Find the finding
    findings = record.get("findings", [])
    target_finding = None
    if finding_id:
        for f in findings:
            if f.get("finding_id") == finding_id:
                target_finding = f
                break
        if target_finding is None:
            raise HTTPException(status_code=404, detail=f"Finding '{finding_id}' not found")
    elif findings:
        target_finding = findings[0]
    else:
        raise HTTPException(status_code=404, detail="No findings available to generate proof for")

    # Load ledger
    from core.evidence.ledger import AssessmentLedger
    from core.evidence.proof_capsule import ProofCapsuleBuilder

    ledger_path = assessment_artifacts_dir / "ledger.jsonl"
    if not ledger_path.exists():
        raise HTTPException(status_code=404, detail="Ledger not found for this assessment")

    ledger = AssessmentLedger(ledger_path, assessment_id=assessment_id)
    head = ledger.head()
    records = ledger.records()

    # Collect proofs and artifacts for this finding
    proofs = []
    artifacts = []
    for ev_id in target_finding.get("evidence_ids", []):
        proof_obj = ledger.get_proof_for_evidence_id(ev_id)
        if proof_obj:
            proofs.append(
                {
                    "evidence_id": ev_id,
                    "leaf_index": proof_obj["leaf_index"],
                    "tree_size": proof_obj["tree_size"],
                    "audit_path": proof_obj["audit_path"],
                }
            )
        art_path = assessment_artifacts_dir / f"{ev_id}.raw"
        if art_path.exists():
            content = art_path.read_text(encoding="utf-8")
            sha256 = hashlib.sha256(content.encode("utf-8")).hexdigest()
            artifacts.append(
                {
                    "evidence_id": ev_id,
                    "content": content,
                    "sha256": f"sha256:{sha256}",
                }
            )

    fid = target_finding.get("finding_id", "F-001")
    capsule_filename = f"{assessment_id}-{fid}.argusproof"
    capsule_path = assessment_artifacts_dir / capsule_filename

    builder = ProofCapsuleBuilder(
        assessment_id=assessment_id,
        finding=target_finding,
        ledger_head=head,
        proofs=proofs,
        artifacts=artifacts,
        ledger_records=records,
        bifrost_telemetry=record.get("bifrost_telemetry"),
        research_citations=record.get("research_sources"),
        simulation=record.get("simulation_mode", False),
    )
    builder.write_capsule_zip(capsule_path)

    return FileResponse(
        capsule_path,
        media_type="application/zip",
        filename=capsule_filename,
    )
