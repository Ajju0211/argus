"""SQLite persistence for ARGUS assessments, findings, checkpoints, and live events.

Uses Write-Ahead Logging (PRAGMA journal_mode=WAL) and foreign keys (PRAGMA foreign_keys=ON)
with a busy timeout so request handlers, SSE streams, and background LangGraph workers
execute concurrently without blocking.
"""

import json
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

TERMINAL_STATUSES = frozenset({"SUCCESS", "FAILED", "PARTIAL_SUCCESS", "CANCELLED", "COMPLETED"})

_SCHEMA = """
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS assessments (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL DEFAULT '',
    created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL,
    completed_at TEXT,
    status TEXT NOT NULL,
    target_type TEXT NOT NULL DEFAULT 'web',
    target_value TEXT NOT NULL DEFAULT '',
    target_json TEXT NOT NULL,
    objective TEXT NOT NULL DEFAULT '',
    objective_json TEXT NOT NULL,
    scope_yaml TEXT NOT NULL DEFAULT '',
    scope_json TEXT NOT NULL,
    scope_raw TEXT NOT NULL,
    simulation INTEGER NOT NULL DEFAULT 0,
    execution_mode TEXT NOT NULL DEFAULT 'live',
    max_iterations INTEGER NOT NULL DEFAULT 10,
    outcome TEXT,
    summary TEXT,
    error TEXT,
    failure_code TEXT,
    failure_message TEXT,
    report_markdown TEXT,
    report_path_md TEXT,
    report_path_pdf TEXT,
    state_json TEXT,
    cancel_requested INTEGER NOT NULL DEFAULT 0,
    pause_requested INTEGER NOT NULL DEFAULT 0,
    langfuse_trace_id TEXT,
    langfuse_session_id TEXT,
    queued_at TEXT,
    started_at TEXT,
    heartbeat_at TEXT,
    worker_id TEXT,
    lease_expires_at TEXT,
    attempts INTEGER NOT NULL DEFAULT 0,
    resume_from_node TEXT
);

CREATE TABLE IF NOT EXISTS events (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    assessment_id TEXT NOT NULL,
    created_at TEXT NOT NULL,
    event_type TEXT NOT NULL,
    node TEXT,
    data_json TEXT NOT NULL,
    seq INTEGER,
    severity TEXT NOT NULL DEFAULT 'info',
    evidence_id TEXT,
    FOREIGN KEY (assessment_id) REFERENCES assessments(id) ON DELETE CASCADE
);

CREATE TABLE IF NOT EXISTS assessment_events (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    event_type TEXT NOT NULL,
    payload TEXT NOT NULL,
    timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    verification_method TEXT,
    affected_asset TEXT NOT NULL,
    impact TEXT,
    remediation TEXT,
    finding_json TEXT,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS evidence_artifacts (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    tool_name TEXT NOT NULL,
    sha256 TEXT NOT NULL,
    file_path TEXT NOT NULL,
    captured_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS graph_checkpoints (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    thread_id TEXT NOT NULL,
    checkpoint_blob BLOB NOT NULL,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

CREATE TABLE IF NOT EXISTS retests (
    id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL REFERENCES assessments(id) ON DELETE CASCADE,
    finding_id TEXT NOT NULL,
    result TEXT NOT NULL,
    evidence_id TEXT,
    tested_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    retest_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_retests_assessment_id
    ON retests (assessment_id);

CREATE INDEX IF NOT EXISTS idx_events_assessment_id
    ON events (assessment_id, id);

CREATE INDEX IF NOT EXISTS idx_assessment_events_id
    ON assessment_events (assessment_id, timestamp);

CREATE INDEX IF NOT EXISTS idx_findings_assessment_id
    ON findings (assessment_id);

CREATE INDEX IF NOT EXISTS idx_evidence_assessment_id
    ON evidence_artifacts (assessment_id);

CREATE INDEX IF NOT EXISTS idx_checkpoints_assessment_id
    ON graph_checkpoints (assessment_id);
"""


def _now() -> str:
    return datetime.now(UTC).isoformat()


def _dumps(value: Any) -> str:
    return json.dumps(value, default=str, sort_keys=True)


class Database:
    """Thread-safe-by-connection SQLite store for assessment lifecycle data."""

    def __init__(self, path: Path | str) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.init_schema()

    def _connect(self) -> sqlite3.Connection:
        connection = sqlite3.connect(self.path, timeout=10.0, check_same_thread=False)
        connection.row_factory = sqlite3.Row
        connection.execute("PRAGMA journal_mode=WAL")
        connection.execute("PRAGMA busy_timeout=10000")
        connection.execute("PRAGMA foreign_keys=ON")
        return connection

    def init_schema(self) -> None:
        with self._connect() as connection:
            connection.executescript(_SCHEMA)
            # Schema evolution: ensure optional columns exist if migrating existing DB
            cursor = connection.execute("PRAGMA table_info(assessments)")
            existing_cols = {row["name"] for row in cursor.fetchall()}
            for col, col_def in [
                ("name", "TEXT NOT NULL DEFAULT ''"),
                ("completed_at", "TEXT"),
                ("target_type", "TEXT NOT NULL DEFAULT 'web'"),
                ("target_value", "TEXT NOT NULL DEFAULT ''"),
                ("objective", "TEXT NOT NULL DEFAULT ''"),
                ("scope_yaml", "TEXT NOT NULL DEFAULT ''"),
                ("execution_mode", "TEXT NOT NULL DEFAULT 'live'"),
                ("pause_requested", "INTEGER NOT NULL DEFAULT 0"),
                ("langfuse_trace_id", "TEXT"),
                ("langfuse_session_id", "TEXT"),
                ("failure_code", "TEXT"),
                ("failure_message", "TEXT"),
                ("queued_at", "TEXT"),
                ("started_at", "TEXT"),
                ("heartbeat_at", "TEXT"),
                ("worker_id", "TEXT"),
                ("lease_expires_at", "TEXT"),
                ("attempts", "INTEGER NOT NULL DEFAULT 0"),
                ("resume_from_node", "TEXT"),
            ]:
                if col not in existing_cols:
                    connection.execute(f"ALTER TABLE assessments ADD COLUMN {col} {col_def}")
            # Index after column migration so legacy databases upgrade cleanly.
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_assessments_queue "
                "ON assessments (status, queued_at)"
            )
            cursor = connection.execute("PRAGMA table_info(events)")
            existing_event_cols = {row["name"] for row in cursor.fetchall()}
            for col, col_def in [
                ("seq", "INTEGER"),
                ("severity", "TEXT NOT NULL DEFAULT 'info'"),
                ("evidence_id", "TEXT"),
            ]:
                if col not in existing_event_cols:
                    connection.execute(f"ALTER TABLE events ADD COLUMN {col} {col_def}")
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_events_assessment_seq "
                "ON events (assessment_id, seq)"
            )

    # ------------------------------------------------------------------
    # Assessment lifecycle
    # ------------------------------------------------------------------
    def create(
        self,
        assessment_id: str,
        *,
        name: str = "",
        status: str = "READY",
        target: dict[str, Any],
        objective: dict[str, Any] | str,
        scope: dict[str, Any],
        scope_raw: str,
        simulation: bool,
        max_iterations: int,
        execution_mode: str | None = None,
        langfuse_trace_id: str | None = None,
        langfuse_session_id: str | None = None,
    ) -> None:
        now = _now()
        target_type = target.get("type", "web")
        target_val = target.get("value") or str(target)
        obj_str = (
            objective if isinstance(objective, str) else objective.get("type", "discover_services")
        )
        obj_dict = objective if isinstance(objective, dict) else {"type": str(objective)}
        exec_mode = execution_mode or ("simulation" if simulation else "live")

        with self._connect() as connection:
            connection.execute(
                """
                INSERT INTO assessments (
                    id, name, created_at, updated_at, status,
                    target_type, target_value, target_json,
                    objective, objective_json,
                    scope_yaml, scope_json, scope_raw,
                    simulation, execution_mode, max_iterations,
                    langfuse_trace_id, langfuse_session_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    assessment_id,
                    name or f"Assessment-{target_val}",
                    now,
                    now,
                    status,
                    target_type,
                    target_val,
                    _dumps(target),
                    obj_str,
                    _dumps(obj_dict),
                    scope_raw,
                    _dumps(scope),
                    scope_raw,
                    int(simulation),
                    exec_mode,
                    max_iterations,
                    langfuse_trace_id,
                    langfuse_session_id,
                ),
            )

    def update_assessment(self, assessment_id: str, **fields: Any) -> None:
        allowed = {
            "name",
            "status",
            "outcome",
            "summary",
            "error",
            "failure_code",
            "failure_message",
            "report_markdown",
            "report_path_md",
            "report_path_pdf",
            "state_json",
            "execution_mode",
            "completed_at",
            "cancel_requested",
            "pause_requested",
            "langfuse_trace_id",
            "langfuse_session_id",
            "queued_at",
            "started_at",
            "heartbeat_at",
            "worker_id",
            "lease_expires_at",
            "attempts",
            "resume_from_node",
        }
        unknown = set(fields) - allowed
        if unknown:
            raise ValueError(f"Unsupported assessment fields: {sorted(unknown)}")
        if not fields:
            return
        assignments = ", ".join(f"{name} = ?" for name in fields)
        values = [fields[name] for name in fields]
        with self._connect() as connection:
            connection.execute(
                f"UPDATE assessments SET {assignments}, updated_at = ? WHERE id = ?",
                (*values, _now(), assessment_id),
            )

    def get(self, assessment_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM assessments WHERE id = ?", (assessment_id,)
            ).fetchone()
        return self._row_to_dict(row) if row else None

    def list_recent(self, limit: int = 20) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM assessments ORDER BY created_at DESC LIMIT ?", (limit,)
            ).fetchall()
        return [self._row_to_dict(row) for row in rows]

    def delete_assessment(self, assessment_id: str) -> bool:
        """Hard-delete an assessment and every persisted child record."""
        child_tables = (
            "events",
            "assessment_events",
            "findings",
            "evidence_artifacts",
            "graph_checkpoints",
        )
        with self._connect() as connection:
            for table in child_tables:
                connection.execute(
                    f"DELETE FROM {table} WHERE assessment_id = ?", (assessment_id,)
                )
            cursor = connection.execute(
                "DELETE FROM assessments WHERE id = ?", (assessment_id,)
            )
            return cursor.rowcount > 0

    @staticmethod
    def _row_to_dict(row: sqlite3.Row) -> dict[str, Any]:
        data = dict(row)
        for key in ("target_json", "objective_json", "scope_json"):
            if data.get(key):
                data[key.removesuffix("_json")] = json.loads(data.pop(key))
            else:
                data.pop(key, None)
        data["simulation"] = bool(data.get("simulation", 0))
        data["execution_mode"] = data.get("execution_mode") or ("simulated" if data["simulation"] else "live")
        if data.get("state_json"):
            data["state"] = json.loads(data["state_json"])
        else:
            data["state"] = None
        return data

    def request_cancel(self, assessment_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                "UPDATE assessments SET cancel_requested = 1, updated_at = ? WHERE id = ?",
                (_now(), assessment_id),
            )
            return cursor.rowcount > 0

    def is_cancel_requested(self, assessment_id: str) -> bool:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT cancel_requested FROM assessments WHERE id = ?", (assessment_id,)
            ).fetchone()
        return bool(row and row["cancel_requested"])

    def clear_cancel(self, assessment_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                "UPDATE assessments SET cancel_requested = 0, updated_at = ? WHERE id = ?",
                (_now(), assessment_id),
            )
            return cursor.rowcount > 0

    def request_pause(self, assessment_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                "UPDATE assessments SET pause_requested = 1, updated_at = ? WHERE id = ?",
                (_now(), assessment_id),
            )
            return cursor.rowcount > 0

    def clear_pause(self, assessment_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                "UPDATE assessments SET pause_requested = 0, updated_at = ? WHERE id = ?",
                (_now(), assessment_id),
            )
            return cursor.rowcount > 0

    def is_pause_requested(self, assessment_id: str) -> bool:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT pause_requested FROM assessments WHERE id = ?", (assessment_id,)
            ).fetchone()
        return bool(row and row["pause_requested"])

    # ------------------------------------------------------------------
    # Durable assessment queue (survives page navigation & process restarts)
    # ------------------------------------------------------------------
    def enqueue(self, assessment_id: str, *, resume_node: str | None = None) -> bool:
        """Mark an assessment as queued for a background worker to claim."""
        now = _now()
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE assessments
                SET status = 'QUEUED', queued_at = ?, updated_at = ?,
                    worker_id = NULL, lease_expires_at = NULL, heartbeat_at = NULL,
                    error = NULL, failure_code = NULL, failure_message = NULL,
                    completed_at = NULL, resume_from_node = ?,
                    cancel_requested = 0, pause_requested = 0
                WHERE id = ?
                """,
                (now, now, resume_node, assessment_id),
            )
            return cursor.rowcount > 0

    def claim_inline(
        self, assessment_id: str, worker_id: str, lease_seconds: int = 90
    ) -> bool:
        """Atomically claim an assessment for in-process (inline) execution.

        A background worker only claims rows in the QUEUED state. Moving the row
        to RUNNING under this lease before the inline thread starts therefore
        prevents the same assessment from being executed twice, and keeps the
        orphan sweeper from re-queueing a run that is still active.
        """
        now = _now()
        lease_deadline = (datetime.now(UTC) + timedelta(seconds=lease_seconds)).isoformat()
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE assessments
                SET status = 'RUNNING', worker_id = ?, started_at = COALESCE(started_at, ?),
                    heartbeat_at = ?, lease_expires_at = ?, updated_at = ?
                WHERE id = ? AND status IN ('QUEUED', 'READY', 'PAUSED', 'FAILED')
                """,
                (worker_id, now, now, lease_deadline, now, assessment_id),
            )
            return cursor.rowcount > 0

    def claim_next_job(
        self, worker_id: str, lease_seconds: int = 90
    ) -> dict[str, Any] | None:
        """Atomically claim the oldest QUEUED job for a worker.

        Uses BEGIN IMMEDIATE so concurrent workers cannot claim the same row.
        """
        lease_deadline = (datetime.now(UTC) + timedelta(seconds=lease_seconds)).isoformat()
        connection = self._connect()
        job_id: str | None = None
        try:
            connection.execute("BEGIN IMMEDIATE")
            row = connection.execute(
                """
                SELECT id FROM assessments
                WHERE status = 'QUEUED' AND cancel_requested = 0
                ORDER BY COALESCE(queued_at, created_at) ASC
                LIMIT 1
                """
            ).fetchone()
            if row is not None:
                job_id = str(row["id"])
                now = _now()
                connection.execute(
                    """
                    UPDATE assessments
                    SET status = 'RUNNING', worker_id = ?, started_at = COALESCE(started_at, ?),
                        heartbeat_at = ?, lease_expires_at = ?, updated_at = ?,
                        attempts = attempts + 1
                    WHERE id = ? AND status = 'QUEUED'
                    """,
                    (worker_id, now, now, lease_deadline, now, job_id),
                )
            connection.commit()
        except Exception:
            connection.rollback()
            raise
        finally:
            connection.close()

        return self.get(job_id) if job_id else None

    def heartbeat(self, assessment_id: str, worker_id: str, lease_seconds: int = 90) -> bool:
        """Renew the worker lease for a running job."""
        now = _now()
        lease_deadline = (datetime.now(UTC) + timedelta(seconds=lease_seconds)).isoformat()
        with self._connect() as connection:
            cursor = connection.execute(
                """
                UPDATE assessments
                SET heartbeat_at = ?, lease_expires_at = ?, updated_at = ?
                WHERE id = ? AND worker_id = ? AND status = 'RUNNING'
                """,
                (now, lease_deadline, now, assessment_id, worker_id),
            )
            return cursor.rowcount > 0

    def release_job(self, assessment_id: str, worker_id: str | None = None) -> None:
        """Release a worker lease without changing the run status."""
        with self._connect() as connection:
            if worker_id:
                connection.execute(
                    """
                    UPDATE assessments
                    SET worker_id = NULL, lease_expires_at = NULL, updated_at = ?
                    WHERE id = ? AND worker_id = ?
                    """,
                    (_now(), assessment_id, worker_id),
                )
            else:
                connection.execute(
                    """
                    UPDATE assessments
                    SET worker_id = NULL, lease_expires_at = NULL, updated_at = ?
                    WHERE id = ?
                    """,
                    (_now(), assessment_id),
                )

    def lease_is_valid(self, assessment_id: str) -> bool:
        """True while a background worker holds a live lease for this run."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT status, lease_expires_at FROM assessments WHERE id = ?",
                (assessment_id,),
            ).fetchone()
        if row is None or row["status"] != "RUNNING":
            return False
        lease = row["lease_expires_at"]
        if not lease:
            return False
        try:
            return datetime.fromisoformat(str(lease)) > datetime.now(UTC)
        except ValueError:
            return False

    def recover_orphans(
        self,
        *,
        max_attempts: int = 3,
        pause_failure_code: str = "WORKER_LOST",
    ) -> list[dict[str, str]]:
        """Recover RUNNING rows whose worker lease expired (process crash/restart).

        Jobs under the retry budget are re-queued so execution resumes from the
        last checkpoint. Jobs that exhausted their attempts are paused with a
        resumable failure code instead of being silently stuck in RUNNING.
        """
        now = _now()
        actions: list[dict[str, str]] = []
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, status, attempts, lease_expires_at
                FROM assessments
                WHERE status = 'RUNNING'
                  AND (lease_expires_at IS NULL OR lease_expires_at < ?)
                """,
                (now,),
            ).fetchall()

            for row in rows:
                assessment_id = str(row["id"])
                attempts = int(row["attempts"] or 0)
                if attempts < max_attempts:
                    connection.execute(
                        """
                        UPDATE assessments
                        SET status = 'QUEUED', queued_at = ?, updated_at = ?,
                            worker_id = NULL, lease_expires_at = NULL, heartbeat_at = NULL
                        WHERE id = ? AND status = 'RUNNING'
                        """,
                        (now, now, assessment_id),
                    )
                    actions.append(
                        {"assessment_id": assessment_id, "action": "requeued"}
                    )
                else:
                    connection.execute(
                        """
                        UPDATE assessments
                        SET status = 'PAUSED', updated_at = ?, worker_id = NULL,
                            lease_expires_at = NULL, heartbeat_at = NULL,
                            failure_code = ?, failure_message = ?
                        WHERE id = ? AND status = 'RUNNING'
                        """,
                        (
                            now,
                            pause_failure_code,
                            "The background worker was interrupted and the retry budget was exhausted. Resume to continue from the last checkpoint.",
                            assessment_id,
                        ),
                    )
                    actions.append(
                        {"assessment_id": assessment_id, "action": "paused"}
                    )
        return actions

    def queue_position(self, assessment_id: str) -> int | None:
        """1-based position among queued jobs, or None when not queued."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT status, queued_at FROM assessments WHERE id = ?",
                (assessment_id,),
            ).fetchone()
            if row is None or row["status"] != "QUEUED":
                return None
            queued_at = row["queued_at"]
            ahead = connection.execute(
                """
                SELECT COUNT(*) AS c FROM assessments
                WHERE status = 'QUEUED'
                  AND COALESCE(queued_at, created_at) < COALESCE(?, created_at)
                """,
                (queued_at,),
            ).fetchone()
        return int(ahead["c"]) + 1 if ahead else 1

    def count_events_after(self, assessment_id: str, event_id: int = 0) -> int:
        """Number of persisted events newer than the cursor (for replay pacing)."""
        with self._connect() as connection:
            row = connection.execute(
                "SELECT COUNT(*) AS c FROM events WHERE assessment_id = ? AND id > ?",
                (assessment_id, event_id),
            ).fetchone()
        return int(row["c"]) if row else 0

    # ------------------------------------------------------------------
    # Checkpoints
    # ------------------------------------------------------------------
    def save_checkpoint(
        self,
        checkpoint_id: str,
        assessment_id: str,
        thread_id: str,
        checkpoint_blob: bytes,
    ) -> None:
        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO graph_checkpoints (
                    id, assessment_id, thread_id, checkpoint_blob, created_at
                ) VALUES (?, ?, ?, ?, ?)
                """,
                (checkpoint_id, assessment_id, thread_id, checkpoint_blob, _now()),
            )

    def get_latest_checkpoint(self, assessment_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                """
                SELECT id, assessment_id, thread_id, checkpoint_blob, created_at
                FROM graph_checkpoints
                WHERE assessment_id = ?
                ORDER BY created_at DESC LIMIT 1
                """,
                (assessment_id,),
            ).fetchone()
        if not row:
            return None
        return dict(row)

    # ------------------------------------------------------------------
    # Findings & Evidence
    # ------------------------------------------------------------------
    def save_finding(self, assessment_id: str, finding: dict[str, Any]) -> None:
        from core.findings.finding_verifier import are_findings_duplicates, merge_two_findings

        with self._connect() as connection:
            rows = connection.execute(
                "SELECT id, finding_json FROM findings WHERE assessment_id = ?",
                (assessment_id,),
            ).fetchall()
            existing_match_id: str | None = None
            existing_match_data: dict[str, Any] | None = None
            for r in rows:
                r_dict = dict(r)
                f_json = json.loads(r_dict["finding_json"]) if r_dict.get("finding_json") else r_dict
                if are_findings_duplicates(f_json, finding):
                    existing_match_id = str(r_dict["id"])
                    existing_match_data = f_json
                    break

            if existing_match_id and existing_match_data:
                finding = merge_two_findings(existing_match_data, finding)
                finding_id = existing_match_id
            else:
                finding_id = finding.get("finding_id") or finding.get("id") or f"find-{uuid4().hex[:8]}"

            connection.execute(
                """
                INSERT OR REPLACE INTO findings (
                    id, assessment_id, title, severity, confidence,
                    verification_method, affected_asset, impact, remediation,
                    finding_json, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    finding_id,
                    assessment_id,
                    finding.get("title", "Untitled Finding"),
                    finding.get("severity", "MEDIUM"),
                    finding.get("confidence", "POTENTIAL"),
                    finding.get("verification_method", ""),
                    finding.get("affected_asset", ""),
                    finding.get("impact", ""),
                    finding.get("remediation", ""),
                    _dumps(finding),
                    finding.get("created_at") or _now(),
                ),
            )

    def get_findings(self, assessment_id: str) -> list[dict[str, Any]]:
        from core.findings.finding_verifier import deduplicate_findings

        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM findings WHERE assessment_id = ? ORDER BY created_at ASC",
                (assessment_id,),
            ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            data = dict(row)
            if data.get("finding_json"):
                parsed = json.loads(data["finding_json"])
                results.append(parsed)
            else:
                results.append(data)
        return deduplicate_findings(results)

    def save_retest(self, assessment_id: str, retest: dict[str, Any]) -> None:
        retest_id = retest.get("retest_id") or retest.get("id") or f"ret-{uuid4().hex[:8]}"
        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO retests (
                    id, assessment_id, finding_id, result, evidence_id, tested_at, retest_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    retest_id,
                    assessment_id,
                    retest.get("finding_id", ""),
                    retest.get("result", "UNKNOWN"),
                    retest.get("evidence_id"),
                    retest.get("tested_at") or _now(),
                    _dumps(retest),
                ),
            )

    def get_retests(self, assessment_id: str, finding_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as connection:
            if finding_id:
                rows = connection.execute(
                    "SELECT * FROM retests WHERE assessment_id = ? AND finding_id = ? ORDER BY tested_at ASC",
                    (assessment_id, finding_id),
                ).fetchall()
            else:
                rows = connection.execute(
                    "SELECT * FROM retests WHERE assessment_id = ? ORDER BY tested_at ASC",
                    (assessment_id,),
                ).fetchall()
        results: list[dict[str, Any]] = []
        for row in rows:
            data = dict(row)
            if data.get("retest_json"):
                parsed = json.loads(data["retest_json"])
                results.append(parsed)
            else:
                results.append(data)
        return results

    def save_evidence_artifact(
        self,
        assessment_id: str,
        tool_name: str,
        sha256: str,
        file_path: str,
        artifact_id: str | None = None,
    ) -> None:
        art_id = artifact_id or f"ev-{uuid4().hex[:8]}"
        with self._connect() as connection:
            connection.execute(
                """
                INSERT OR REPLACE INTO evidence_artifacts (
                    id, assessment_id, tool_name, sha256, file_path, captured_at
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (art_id, assessment_id, tool_name, sha256, file_path, _now()),
            )

    def get_evidence_artifacts(self, assessment_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                "SELECT * FROM evidence_artifacts WHERE assessment_id = ? ORDER BY captured_at ASC",
                (assessment_id,),
            ).fetchall()
        return [dict(r) for r in rows]

    # ------------------------------------------------------------------
    # Event stream
    # ------------------------------------------------------------------
    def append_event(
        self,
        assessment_id: str,
        event_type: str,
        *,
        node: str | None = None,
        data: dict[str, Any] | None = None,
        severity: str = "info",
        evidence_id: str | None = None,
        mode: str | None = None,
    ) -> int:
        now = _now()
        event_data = dict(data or {})
        rec = self.get(assessment_id)
        eff_mode = mode or event_data.get("execution_mode") or (
            (rec.get("execution_mode") or ("simulated" if rec.get("simulation") else "live"))
            if rec else "live"
        )
        if eff_mode == "simulated":
            eff_mode = "simulation"
        event_data["execution_mode"] = eff_mode
        eff_evidence_id = evidence_id or event_data.get("evidence_id")
        payload = _dumps(event_data)
        with self._connect() as connection:
            cursor = connection.execute(
                """
                SELECT COALESCE(MAX(seq), 0) + 1 AS next_seq
                FROM events
                WHERE assessment_id = ?
                """,
                (assessment_id,),
            )
            next_seq = int(cursor.fetchone()["next_seq"])

            cursor = connection.execute(
                """
                INSERT INTO events (assessment_id, created_at, event_type, node, data_json, seq, severity, evidence_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (assessment_id, now, event_type, node, payload, next_seq, severity, eff_evidence_id),
            )
            event_id = int(cursor.lastrowid or 0)
            connection.execute(
                """
                INSERT INTO assessment_events (id, assessment_id, event_type, payload, timestamp)
                VALUES (?, ?, ?, ?, ?)
                """,
                (f"evt-{event_id}", assessment_id, event_type, payload, now),
            )
            return event_id

    def events_after(
        self, assessment_id: str, event_id: int = 0, limit: int = 200
    ) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """
                SELECT id, created_at, event_type, node, data_json, seq, severity, evidence_id
                FROM events
                WHERE assessment_id = ? AND id > ?
                ORDER BY id ASC
                LIMIT ?
                """,
                (assessment_id, event_id, limit),
            ).fetchall()
        result = []
        for row in rows:
            p_data = json.loads(row["data_json"])
            seq_val = row["seq"] if "seq" in row.keys() and row["seq"] is not None else row["id"]
            sev_val = row["severity"] if "severity" in row.keys() and row["severity"] is not None else "info"
            ev_id_val = row["evidence_id"] if "evidence_id" in row.keys() and row["evidence_id"] is not None else p_data.get("evidence_id")
            mode_val = p_data.get("execution_mode", "live")
            if mode_val == "simulated":
                mode_val = "simulation"

            result.append({
                "id": row["id"],
                "created_at": row["created_at"],
                "event_type": row["event_type"],
                "node": row["node"],
                "data": p_data,
                "seq": seq_val,
                "ts": row["created_at"],
                "run_id": assessment_id,
                "mode": mode_val,
                "type": row["event_type"],
                "severity": sev_val,
                "payload": p_data,
                "evidence_id": ev_id_val,
            })
        return result

    def get_events(self, assessment_id: str) -> list[dict[str, Any]]:
        """Returns all events for an assessment ordered by id ASC."""
        return self.events_after(assessment_id, event_id=0, limit=1000)
