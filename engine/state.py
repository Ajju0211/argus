"""LangGraph Assessment State Schema for ARGUS.

Enforces strict typing, execution budget constraints, and deterministic
tracking of topology, findings, and recovery states.
"""

from datetime import datetime
from typing import Any

from pydantic import BaseModel, ConfigDict, Field
from typing_extensions import TypedDict


class ExecutionBudget(BaseModel):
    """Enforces execution boundaries and resource caps."""

    model_config = ConfigDict(frozen=True)

    max_duration_seconds: int = 1800
    max_iterations: int = 20
    max_model_calls: int = 40
    iterations_used: int = 0
    model_calls_used: int = 0
    total_tokens_used: int = 0
    context_tokens_estimated: int = 0
    context_compaction_count: int = 0
    context_budget_utilization: float = 0.0  # 0.0-1.0 fraction of available budget used


class CancellationState(BaseModel):
    """Tracks explicit user or system cancellation signals."""

    model_config = ConfigDict(frozen=True)

    is_cancelled: bool = False
    cancelled_at: datetime | None = None
    cancelled_by: str | None = None
    reason: str | None = None


class CompletionEvaluation(BaseModel):
    """Deterministic verdict on whether the assessment objective was achieved."""

    model_config = ConfigDict(frozen=True)

    is_completed: bool = False
    outcome: str = (
        "IN_PROGRESS"  # SUCCESS | PARTIAL_SUCCESS | PAUSED | BLOCKED | FAILED | CANCELLED
    )
    satisfied_goals: list[str] = Field(default_factory=list)
    verification_evidence_ids: list[str] = Field(default_factory=list)
    criteria_results: list[dict[str, Any]] = Field(default_factory=list)
    unmet_criteria: list[str] = Field(default_factory=list)
    proof_tier: str | None = None
    summary: str = ""


class RecoveryState(BaseModel):
    """Tracks error handling, bounded backoff, and action retry counters."""

    model_config = ConfigDict(frozen=True)

    consecutive_failures: int = 0
    max_consecutive_failures: int = 3
    consecutive_blocks: int = 0
    max_consecutive_blocks: int = 3
    max_replans: int = 8
    active_backoff_seconds: float = 0.0
    last_failure_type: str | None = None
    # Concrete failure context, retained so diagnosis/replanning can act on it
    # even after ``current_action`` has been cleared.
    last_error: str | None = None
    last_failed_tool: str | None = None
    last_failed_action_id: str | None = None
    last_failed_fingerprint: str | None = None
    retry_counts_by_action: dict[str, int] = Field(default_factory=dict)


class AssessmentState(TypedDict):
    """Complete LangGraph state dictionary."""

    # Assessment & Scope Identity
    assessment_id: str
    target: dict[str, Any]  # {"type": "web" | "network", "value": "http://lab:8080"}
    assessment_objective: dict[str, Any]  # e.g. {"find_cve": True, "required_hosts": 1}
    scope_id: str
    scope_version: str
    scope_snapshot_hash: str  # SHA-256 of active scope document
    status: str  # DRAFT | VALIDATING | READY | RUNNING | PAUSED | COMPLETED | FAILED | CANCELLED

    # Dynamic Capability Context
    tool_registry_version: str
    available_tools: list[dict[str, Any]]  # Tool descriptors from Module 03
    capabilities: list[dict[str, Any]]  # Preflight readiness probes for registry tools (LE-03)

    # Environment & Universal Connectivity Context (LE-08)
    environment_type: str | None
    environment_discovered_targets: list[dict[str, Any]]
    connectivity_routes: dict[str, Any]
    active_network_attachments: list[str]

    # Knowledge Base & Topology
    discovered_assets: list[str]  # ["192.168.100.5", "target.internal"]
    unauthorized_discovered_assets: list[str]  # Discovered hosts outside scope policy, segregated from planner
    discovered_services: list[
        dict[str, Any]
    ]  # [{"port": 8080, "service": "http", "version": "1.0.0"}]
    observations: list[dict[str, Any]]  # Normalized observation structures
    research_refs: list[dict[str, Any]]  # Tavily retrieved CVE intelligence & advisories
    latest_research: dict[str, Any] | None  # Last RESEARCH_INTEL event (query, sources, iteration)
    research_history: list[dict[str, Any]]  # Complete log of threat research queries
    footholds: list[dict[str, Any]]  # Serialized FootholdEvidence list proving compromised source hosts

    # Planning & Audit History
    current_strategy: str  # INITIAL_RECON | SERVICE_ENUMERATION | CVE_VERIFICATION
    current_action: dict[str, Any] | None  # Active ActionProposal
    resolved_ip: str | None  # Policy-approved DNS result pinned for execution (S-02)
    action_history: list[str]  # Fingerprints of dispatched actions
    executed_actions: list[dict[str, Any]]
    chain_progress: list[dict[str, Any]]  # Per-step evidence records for authorized chains (L-04)
    chain_summary: dict[str, Any]  # Chain authorization summary for reporting (L-04)
    blocked_actions: list[dict[str, Any]]

    # Findings & Integrity
    evidence_refs: list[dict[str, Any]]  # List of {"evidence_id": "...", "sha256": "..."}
    findings: list[dict[str, Any]]  # Verified & potential findings
    rejected_findings: list[dict[str, Any]]  # Findings rejected during verification pipeline (FV-04)

    # Reporting & Telemetry
    execution_mode: str  # Canonical mode: "live" | "simulation" (D-02, LE-01)
    simulation_mode: bool  # Whether the run used simulated tool output (C-05)
    report_markdown: str  # Final generated Markdown report (E-03)
    report_path: str | None  # On-disk report location, when written
    telemetry: list[dict[str, Any]]  # Bifrost provider/token/latency events
    langfuse_trace_id: str | None
    langfuse_session_id: str | None

    # Operational Controls & Budgets
    budget: dict[str, Any]  # Serialized ExecutionBudget
    cancellation: dict[str, Any]  # Serialized CancellationState
    recovery: dict[str, Any]  # Serialized RecoveryState
    completion: dict[str, Any]  # Serialized CompletionEvaluation
    failure_diagnosis: dict[str, Any] | None  # Action failure diagnosis (DP-03)
    replan_count: int  # Adaptive replan iteration counter (DP-04)
    started_at: str
    deadline_at: str | None
    stop_reason: str | None
    context_summary: dict[str, Any] | None  # Persisted compaction snapshot
