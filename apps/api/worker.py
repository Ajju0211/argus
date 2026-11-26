"""Durable background worker for ARGUS assessments.

The API enqueues assessments into SQLite; this process claims them and executes
the LangGraph orchestrator. It is deliberately independent of the HTTP server so
runs keep executing while the operator navigates the dashboard, closes the
browser, or when the API restarts for a deploy/reload.

Run with::

    python -m apps.api.worker

Crash safety: the active worker holds a time-limited lease that it renews every
heartbeat. If the process dies, :meth:`Database.recover_orphans` re-queues the
run (resuming from its last checkpoint) or pauses it once the retry budget is
exhausted.
"""

from __future__ import annotations

import logging
import os
import signal
import threading
import time
from pathlib import Path

from apps.api.database import Database
from apps.api.runner import AssessmentRunner
from core.config import get_settings

logger = logging.getLogger(__name__)


def _env_int(name: str, default: int) -> int:
    try:
        return int(os.getenv(name, str(default)))
    except ValueError:
        return default


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.getenv(name, str(default)))
    except ValueError:
        return default


def _announce_recovery(database: Database, actions: list[dict[str, str]]) -> None:
    for item in actions:
        assessment_id = item["assessment_id"]
        action = item["action"]
        logger.info("Recovered orphaned assessment %s (%s)", assessment_id, action)
        try:
            database.append_event(
                assessment_id,
                "assessment_requeued" if action == "requeued" else "assessment_paused",
                data={
                    "worker_recovery": True,
                    "action": action,
                    "message": (
                        "Background worker was interrupted; execution re-queued from the last checkpoint."
                        if action == "requeued"
                        else "Background worker was interrupted and the retry budget was exhausted."
                    ),
                },
            )
        except Exception:
            logger.warning("Failed to record recovery event for %s", assessment_id, exc_info=True)


def run_worker() -> None:
    settings = get_settings()

    worker_id = f"worker-{os.getpid()}"
    lease_seconds = _env_int("ARGUS_WORKER_LEASE_SECONDS", 90)
    concurrency = max(1, _env_int("ARGUS_WORKER_CONCURRENCY", 4))
    poll_seconds = max(0.2, _env_float("ARGUS_WORKER_POLL_SECONDS", 1.0))
    sweep_seconds = max(5.0, _env_float("ARGUS_WORKER_SWEEP_SECONDS", 30.0))
    max_attempts = max(1, _env_int("ARGUS_WORKER_MAX_ATTEMPTS", 3))

    database = Database(settings.DB_PATH)
    runner = AssessmentRunner(
        database,
        Path(settings.ARTIFACTS_DIR),
        simulation_default=settings.SIMULATION_MODE,
        worker_id=worker_id,
        lease_seconds=lease_seconds,
    )

    stop = threading.Event()

    def _handle_signal(signum: int, _frame: object) -> None:
        logger.info("Received signal %s; stopping job intake", signum)
        stop.set()

    signal.signal(signal.SIGTERM, _handle_signal)
    signal.signal(signal.SIGINT, _handle_signal)

    _announce_recovery(
        database, database.recover_orphans(max_attempts=max_attempts)
    )

    logger.info(
        "argus worker %s online (concurrency=%s, lease=%ss, poll=%ss)",
        worker_id,
        concurrency,
        lease_seconds,
        poll_seconds,
    )

    last_sweep = time.monotonic()
    while not stop.is_set():
        try:
            if time.monotonic() - last_sweep >= sweep_seconds:
                last_sweep = time.monotonic()
                _announce_recovery(
                    database, database.recover_orphans(max_attempts=max_attempts)
                )

            if runner.active_count() >= concurrency:
                stop.wait(poll_seconds)
                continue

            job = database.claim_next_job(worker_id, lease_seconds=lease_seconds)
            if job is None:
                stop.wait(poll_seconds)
                continue

            logger.info(
                "Claimed assessment %s (attempt %s)", job.get("id"), job.get("attempts")
            )
            if not runner.start_claimed(job):
                logger.warning("Could not start claimed assessment %s", job.get("id"))
        except Exception:
            logger.exception("Worker loop error")
            stop.wait(poll_seconds)

    logger.info("Worker %s shutting down; waiting for active runs", worker_id)
    deadline = time.monotonic() + lease_seconds
    while runner.active_count() > 0 and time.monotonic() < deadline:
        time.sleep(0.5)
    logger.info("Worker %s stopped", worker_id)


def main() -> None:
    logging.basicConfig(
        level=os.getenv("ARGUS_LOG_LEVEL", "INFO").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    run_worker()


if __name__ == "__main__":
    main()
