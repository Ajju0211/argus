"""FastAPI application entrypoint for ARGUS.

Serves the assessment API, the SSE telemetry stream, generated reports, and a
dependency-free judge dashboard from the same origin.
"""

import hashlib
import os
import re
import sys
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse

from apps.api.database import Database
from apps.api.routers.assessments import router as assessments_router
from apps.api.routers.scope import router as scope_router
from apps.api.runner import AssessmentRunner
from core.config import get_settings

STATIC_DIR = Path(__file__).parent / "static"


def create_app(
    *,
    database_path: Path | str | None = None,
    artifacts_dir: Path | str | None = None,
    simulation_default: bool | None = None,
    model_gateway: Any = None,
    tool_executor: Any = None,
    validate_boot: bool | None = None,
) -> FastAPI:
    """Builds the API with optional test injection for the gateway and executor."""
    settings = get_settings()
    simulation = simulation_default if simulation_default is not None else settings.SIMULATION_MODE

    # Startup Config Gate (Item 1): Live mode must fail loudly on any missing config or unreachable gateway
    should_validate = (
        validate_boot
        if validate_boot is not None
        else ("pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ)
    )
    if should_validate and not simulation:
        from core.config import validate_startup_config

        check_net = "PYTEST_CURRENT_TEST" not in os.environ or os.environ.get("ARGUS_TEST_CHECK_GATEWAY") == "1"
        validate_startup_config(settings, check_gateway=check_net)

    db = Database(database_path or settings.DB_PATH)
    artifacts = Path(artifacts_dir or settings.ARTIFACTS_DIR)

    # "worker": the API only enqueues jobs; apps/api/worker.py executes them and
    #           runs survive API restarts / browser navigation.
    # "inline": in-process daemon threads (default for tests and single-box dev).
    queue_mode = (os.getenv("ARGUS_QUEUE_MODE", "inline") or "inline").strip().lower()
    if queue_mode not in {"inline", "worker"}:
        queue_mode = "inline"
    recovery_max_attempts = max(
        1, int(os.getenv("ARGUS_WORKER_MAX_ATTEMPTS", "3") or "3")
    )

    def _recover_inline_jobs() -> None:
        """Re-launch runs orphaned by an API restart (inline mode only)."""
        try:
            actions = db.recover_orphans(max_attempts=recovery_max_attempts)
        except Exception:
            import logging

            logging.getLogger(__name__).warning("Orphan recovery failed", exc_info=True)
            return
        for item in actions:
            assessment_id = item["assessment_id"]
            try:
                db.append_event(
                    assessment_id,
                    "assessment_requeued"
                    if item["action"] == "requeued"
                    else "assessment_paused",
                    data={
                        "worker_recovery": True,
                        "action": item["action"],
                        "message": "API restart detected; resuming from the last checkpoint.",
                    },
                )
                if item["action"] == "requeued":
                    record = db.get(assessment_id)
                    if record is not None:
                        # Take the same atomic claim the inline runner uses so a
                        # background worker cannot execute this row as well.
                        worker_id = app.state.runner.worker_id or f"api-{os.getpid()}"
                        if db.claim_inline(
                            assessment_id,
                            worker_id,
                            lease_seconds=app.state.runner.lease_seconds,
                        ):
                            app.state.runner.start_claimed(record)
                        else:
                            import logging

                            logging.getLogger(__name__).info(
                                "Assessment %s was already claimed elsewhere; skipping inline recovery",
                                assessment_id,
                            )
            except Exception:
                import logging

                logging.getLogger(__name__).warning(
                    "Failed to recover assessment %s", assessment_id, exc_info=True
                )

    @asynccontextmanager
    async def lifespan(_: FastAPI):
        if queue_mode == "inline":
            _recover_inline_jobs()
        yield

    app = FastAPI(
        title="ARGUS Autonomous Security Testing API",
        version="0.1.0",
        description=(
            "Authorized, evidence-backed autonomous penetration testing. "
            "Every confirmed finding carries cryptographic proof."
        ),
        lifespan=lifespan,
    )
    from integrations.langfuse.tracer import get_langfuse_tracer
    app.state.tracer = get_langfuse_tracer()
    app.state.db = db
    app.state.settings = settings
    app.state.artifacts_dir = artifacts
    app.state.simulation_default = simulation
    app.state.queue_mode = queue_mode
    app.state.recovery_max_attempts = recovery_max_attempts
    app.state.runner = AssessmentRunner(
        db,
        artifacts,
        simulation_default=simulation,
        model_gateway=model_gateway,
        tool_executor=tool_executor,
        worker_id=f"api-{os.getpid()}",
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.CORS_ORIGINS),
        allow_credentials=False,
        allow_methods=["GET", "POST", "DELETE", "OPTIONS"],
        allow_headers=["Content-Type", "Last-Event-ID", "Authorization", "X-API-Key"],
    )

    @app.middleware("http")
    async def security_headers(request: Request, call_next: Any) -> Any:
        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "geolocation=(), microphone=()")
        response.headers.setdefault(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'self' 'unsafe-inline'; "
            "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
            "connect-src 'self'; frame-ancestors 'none'",
        )
        return response

    app.include_router(assessments_router)
    app.include_router(scope_router)

    @app.get("/healthz", tags=["system"])
    def health() -> dict[str, Any]:
        """Stack health check returning mode, bifrost, tools, and db status (LE-06)."""
        settings = get_settings()
        db_ok = True
        try:
            db.get("test-healthz-nonexistent")
        except Exception:
            db_ok = False

        from core.executor.tool_registry import get_default_registry
        from integrations.tools.zap_adapter import ZapAdapter

        registry = get_default_registry()
        tools_status: dict[str, bool] = {}
        for tool in registry.list_tools():
            is_avail, _ = tool.check_availability()
            tools_status[tool.tool_name] = is_avail
        if "zap" not in tools_status:
            is_avail, _ = ZapAdapter().check_availability()
            tools_status["zap"] = is_avail

        bifrost_ready = bool(
            settings.BIFROST_API_KEY
            or (settings.BIFROST_ADMIN_USERNAME and settings.BIFROST_ADMIN_PASSWORD)
        )

        overall = "ok" if db_ok else "degraded"

        return {
            "status": overall,
            "service": "argus-api",
            "mode": settings.EXECUTION_MODE,
            "db": "ok" if db_ok else "unavailable",
            "bifrost": "ok" if bifrost_ready else "unavailable",
            "tools": tools_status,
        }

    @app.get("/api/v1/capabilities", tags=["system"])
    def get_capabilities() -> dict[str, Any]:
        """Returns availability, versions, and readiness of security tools and LLM gateway (LE-03)."""
        import shutil
        from core.executor.tool_registry import get_default_registry
        from integrations.tools.zap_adapter import ZapAdapter

        settings = get_settings()
        registry = get_default_registry()
        tools_info: list[dict[str, Any]] = []

        def _clean_reason(r: str | None) -> str | None:
            if not r:
                return None
            return re.sub(r"/(?:Users|private|home|var)/[^\s'\"]+", "[DIR]", r)

        for tool in registry.list_tools():
            is_avail, reason = tool.check_availability()
            version: str | None = None
            if hasattr(tool, "get_nuclei_version"):
                version = tool.get_nuclei_version()
            elif hasattr(tool, "client") and hasattr(tool.client, "get_version"):
                version = tool.client.get_version()
            elif hasattr(tool, "get_version"):
                version = tool.get_version()
            elif tool.tool_name == "nmap":
                bin_path = shutil.which("nmap")
                if bin_path:
                    try:
                        import subprocess
                        res = subprocess.run([bin_path, "--version"], capture_output=True, text=True, timeout=2)
                        first = (res.stdout or "").splitlines()[0] if res.stdout else "unknown"
                        version = first.split()[2] if len(first.split()) >= 3 else "unknown"
                    except Exception:
                        version = "unknown"

            manifest = getattr(tool, "manifest", None)
            risk_val = manifest.risk.value if manifest and hasattr(manifest, "risk") else "LOW"
            cat_val = manifest.primary_category if manifest and hasattr(manifest, "primary_category") else (tool.categories[0] if tool.categories else "network_recon")

            tools_info.append({
                "name": tool.tool_name,
                "tool": tool.tool_name,
                "available": is_avail,
                "version": version,
                "reason": _clean_reason(reason),
                "risk": risk_val,
                "category": cat_val,
                "categories": tool.categories,
                "capabilities": tool.capabilities,
            })

        if not any(t["tool"] == "zap" for t in tools_info):
            zap = ZapAdapter()
            is_avail, reason = zap.check_availability()
            manifest = getattr(zap, "manifest", None)
            risk_val = manifest.risk.value if manifest and hasattr(manifest, "risk") else "LOW"
            cat_val = manifest.primary_category if manifest and hasattr(manifest, "primary_category") else "passive_vuln_scan"
            tools_info.append({
                "name": "zap",
                "tool": "zap",
                "available": is_avail,
                "version": zap.client.get_version() if is_avail else None,
                "reason": _clean_reason(reason),
                "risk": risk_val,
                "category": cat_val,
                "categories": zap.categories,
                "capabilities": zap.capabilities,
            })

        template_count = 0
        template_hash = None
        tpl_dir = Path(settings.NUCLEI_TEMPLATES_DIR)
        if tpl_dir.exists() and tpl_dir.is_dir():
            tpl_files = sorted([p for p in tpl_dir.rglob("*.yaml") if p.is_file()])
            template_count = len(tpl_files)
            if template_count > 0:
                h = hashlib.sha256()
                for p in tpl_files:
                    h.update(p.name.encode())
                    h.update(p.read_bytes())
                template_hash = h.hexdigest()[:16]

        bifrost_ready = bool(
            settings.BIFROST_API_KEY
            or (settings.BIFROST_ADMIN_USERNAME and settings.BIFROST_ADMIN_PASSWORD)
        )
        zap_avail = any(t["tool"] == "zap" and t["available"] for t in tools_info)

        return {
            "execution_mode": settings.EXECUTION_MODE,
            "bifrost_reachable": bifrost_ready,
            "zap_reachable": zap_avail,
            "template_count": template_count,
            "template_hash": template_hash,
            "tools": tools_info,
            "bifrost": {
                "available": bifrost_ready,
                "reachable": bifrost_ready,
                "primary_model": settings.BIFROST_PRIMARY_MODEL,
                "fallback_model": settings.BIFROST_FALLBACK_MODEL,
            },
        }

    @app.post("/api/v1/proof/verify", tags=["proof"])
    async def verify_proof_upload(request: Request) -> JSONResponse:
        """Verifies an uploaded .argusproof Proof Capsule archive (Spec 11)."""
        import tempfile

        from core.evidence.proof_capsule import verify_capsule_archive

        body = await request.body()
        if not body:
            return JSONResponse({"verdict": "FAILED", "reasons": ["Empty request body"]}, status_code=400)

        with tempfile.NamedTemporaryFile(suffix=".argusproof", delete=False) as tmp:
            tmp.write(body)
            tmp_path = Path(tmp.name)

        try:
            result = verify_capsule_archive(tmp_path)
            return JSONResponse(result)
        finally:
            if tmp_path.exists():
                tmp_path.unlink()

    @app.get("/", include_in_schema=False)
    def dashboard() -> Any:
        index = STATIC_DIR / "index.html"
        if not index.exists():
            return JSONResponse(
                {"service": "argus-api", "dashboard": "not installed"}, status_code=200
            )
        return FileResponse(index, media_type="text/html")

    return app


app = create_app(
    validate_boot="pytest" not in sys.modules and "PYTEST_CURRENT_TEST" not in os.environ
)
