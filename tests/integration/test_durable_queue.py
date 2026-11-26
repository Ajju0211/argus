"""Durable queue, worker lease, and orphan-recovery tests.

These cover the guarantee that assessments keep executing independently of the
dashboard: jobs are claimed exactly once, leases expire safely, interrupted runs
are re-queued from their checkpoint, and the API only enqueues in worker mode.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any

from fastapi.testclient import TestClient

from apps.api.database import Database
from apps.api.main import create_app
from tests.integration.test_api import (
    SCOPE_YAML,
    TARGET_URL,
    _achieved,
    _nmap_xml,
)

TARGET: dict[str, Any] = {"type": "web", "value": TARGET_URL}


def _seed(db: Database, assessment_id: str = "asm-queue-1") -> None:
    db.create(
        assessment_id,
        status="QUEUED",
        target=TARGET,
        objective={"type": "discover_services"},
        scope={},
        scope_raw="",
        simulation=True,
        max_iterations=1,
    )


def _age_lease(db: Database, assessment_id: str) -> None:
    db.update_assessment(
        assessment_id, lease_expires_at="2000-01-01T00:00:00+00:00"
    )


def test_claim_is_atomic_and_lease_is_exclusive(tmp_path: Path) -> None:
    db = Database(tmp_path / "queue.db")
    _seed(db)
    assert db.enqueue("asm-queue-1")

    claimed = db.claim_next_job("worker-a", lease_seconds=60)
    assert claimed is not None
    assert claimed["status"] == "RUNNING"
    assert claimed["worker_id"] == "worker-a"
    assert claimed["attempts"] == 1
    assert db.lease_is_valid("asm-queue-1")

    # A second worker cannot steal an actively leased job.
    assert db.claim_next_job("worker-b", lease_seconds=60) is None

    assert db.heartbeat("asm-queue-1", "worker-b", lease_seconds=60) is False
    assert db.heartbeat("asm-queue-1", "worker-a", lease_seconds=60) is True

    db.update_assessment("asm-queue-1", status="SUCCESS")
    assert db.lease_is_valid("asm-queue-1") is False


def test_recover_orphans_requeues_then_pauses_after_budget(tmp_path: Path) -> None:
    db = Database(tmp_path / "queue.db")
    _seed(db)

    for attempt in range(2):
        assert db.enqueue("asm-queue-1")
        claimed = db.claim_next_job(f"worker-{attempt}", lease_seconds=60)
        assert claimed is not None
        _age_lease(db, "asm-queue-1")
        actions = db.recover_orphans(max_attempts=3)
        assert {"assessment_id": "asm-queue-1", "action": "requeued"} in actions
        assert db.get("asm-queue-1")["status"] == "QUEUED"

    # Third claim exhausts the budget; the next sweep pauses instead of looping.
    assert db.enqueue("asm-queue-1")
    claimed = db.claim_next_job("worker-final", lease_seconds=60)
    assert claimed is not None
    assert claimed["attempts"] == 3
    _age_lease(db, "asm-queue-1")
    actions = db.recover_orphans(max_attempts=3)
    assert {"assessment_id": "asm-queue-1", "action": "paused"} in actions
    paused = db.get("asm-queue-1")
    assert paused["status"] == "PAUSED"
    assert paused["failure_code"] == "WORKER_LOST"


def test_enqueue_clears_terminal_flags(tmp_path: Path) -> None:
    db = Database(tmp_path / "queue.db")
    _seed(db)
    db.update_assessment(
        "asm-queue-1",
        status="FAILED",
        failure_code="LLM_UNREACHABLE",
        failure_message="gateway down",
        cancel_requested=1,
    )
    db.enqueue("asm-queue-1")
    record = db.get("asm-queue-1")
    assert record["status"] == "QUEUED"
    assert record["failure_code"] is None
    assert record["cancel_requested"] == 0
    assert record["completed_at"] is None


def _worker_client(tmp_path: Path) -> TestClient:
    app = create_app(
        database_path=tmp_path / "argus.db",
        artifacts_dir=tmp_path / "artifacts",
        simulation_default=True,
        model_gateway=_achieved,
        tool_executor=lambda proposal: (0, _nmap_xml(), ""),
    )
    return TestClient(app)


def test_worker_mode_enqueues_without_inline_thread(
    tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.setenv("ARGUS_QUEUE_MODE", "worker")
    with _worker_client(tmp_path) as client:
        app = client.app
        response = client.post(
            "/api/v1/assessments",
            json={
                "target": TARGET_URL,
                "scope": SCOPE_YAML,
                "objective": {"type": "discover_services", "required_hosts": 1},
                "simulation": True,
                "max_iterations": 3,
            },
        )
        assert response.status_code == 201, response.text
        created = response.json()
        assessment_id = created["assessment_id"]
        assert created["status"] == "QUEUED"
        assert created["queue_position"] == 1
        # The API process itself must not execute the run.
        assert app.state.runner.active_count() == 0

        db: Database = app.state.db
        job = db.claim_next_job("test-worker", lease_seconds=60)
        assert job is not None
        assert app.state.runner.start_claimed(job) is True

        deadline = time.time() + 20
        final: dict[str, Any] = {}
        while time.time() < deadline:
            final = client.get(f"/api/v1/assessments/{assessment_id}").json()
            if final["is_terminal"]:
                break
            time.sleep(0.05)
        assert final["is_terminal"] is True
        assert db.count_events_after(assessment_id) > 0


def test_stale_running_job_is_requeued_on_start(
    tmp_path: Path, monkeypatch: Any
) -> None:
    monkeypatch.setenv("ARGUS_QUEUE_MODE", "worker")
    with _worker_client(tmp_path) as client:
        app = client.app
        created = client.post(
            "/api/v1/assessments",
            json={
                "target": TARGET_URL,
                "scope": SCOPE_YAML,
                "objective": {"type": "discover_services", "required_hosts": 1},
                "simulation": True,
                "max_iterations": 2,
            },
        ).json()
        assessment_id = created["assessment_id"]

        db: Database = app.state.db
        job = db.claim_next_job("dead-worker", lease_seconds=60)
        assert job is not None
        _age_lease(db, assessment_id)

        # /start must detect the dead lease and re-enqueue rather than no-op.
        response = client.post(f"/api/v1/assessments/{assessment_id}/start")
        assert response.status_code == 200, response.text
        assert response.json()["status"] == "QUEUED"
        assert db.get(assessment_id)["status"] == "QUEUED"
