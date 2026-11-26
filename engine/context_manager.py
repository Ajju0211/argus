"""Context Management System for ARGUS LangGraph Agentic Loop.

Provides token-budget enforcement, context compaction, evidence referencing,
and observability for the planning node. Designed to integrate with the existing
prompt builder, evidence vault, and Langfuse tracer without introducing duplicate
memory or storage systems.
"""

from __future__ import annotations

import json
import logging
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any

from engine.prompts import format_planning_prompt, summarize_observations

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Model Context Limits & Catalog
# ---------------------------------------------------------------------------

MODEL_TOKEN_LIMITS: dict[str, int] = {
    "anthropic/claude-3-7-sonnet": 200_000,
    "anthropic/claude-3-5-sonnet-20241022": 200_000,
    "anthropic/claude-3-5-sonnet": 200_000,
    "anthropic/claude-3-5-haiku": 200_000,
    "anthropic/claude-3-haiku-20240307": 200_000,
    "anthropic/claude-3-opus-20240229": 200_000,
    "openai/gpt-4o": 128_000,
    "openai/gpt-4o-mini": 128_000,
    "openai/gpt-4-turbo": 128_000,
    "openai/gpt-4": 8_192,
    "openai/gpt-3.5-turbo": 16_384,
    "google/gemini-1.5-pro": 1_000_000,
    "google/gemini-1.5-flash": 1_000_000,
    "deepseek/deepseek-chat": 64_000,
    "default": 128_000,
}

DEFAULT_RESERVE_RATIO: float = 0.25
DEFAULT_COMPACTION_THRESHOLD: float = 0.80
MAX_OBSERVATION_FIELD_CHARS: int = 500


def resolve_model_token_limit(model_name: str) -> int:
    """Resolve maximum context tokens by exact model name or pattern matching."""
    if model_name in MODEL_TOKEN_LIMITS:
        return MODEL_TOKEN_LIMITS[model_name]

    m_lower = model_name.lower()
    if "claude" in m_lower:
        return 200_000
    if "gpt-4o" in m_lower or "gpt-4-turbo" in m_lower:
        return 128_000
    if "gpt-4" in m_lower:
        return 8_192
    if "gemini" in m_lower:
        return 1_000_000
    if "deepseek" in m_lower:
        return 64_000

    return MODEL_TOKEN_LIMITS.get("default", 128_000)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def estimate_tokens(text: str) -> int:
    """Estimate token count using a 4-char-per-token heuristic.

    Avoids an external tokenizer dependency while remaining conservative
    and fast for budget enforcement.
    """
    return max(1, len(text) // 4)


def estimate_payload_bytes(payload_dict_or_str: Any) -> int:
    """Estimate payload byte size for transport and logging."""
    if isinstance(payload_dict_or_str, str):
        return len(payload_dict_or_str.encode("utf-8"))
    try:
        serialized = json.dumps(payload_dict_or_str, default=str)
        return len(serialized.encode("utf-8"))
    except Exception:
        return 0


# ---------------------------------------------------------------------------
# Data structures
# ---------------------------------------------------------------------------

@dataclass
class ContextBudget:
    """Encapsulates per-model token limits, reservations, and thresholds.

    Reserves space for:
    - System prompts
    - Tool schemas and shortlist manifests
    - Expected model output
    """

    model_name: str
    max_tokens: int = 0
    reserve_ratio: float = DEFAULT_RESERVE_RATIO
    compaction_threshold: float = DEFAULT_COMPACTION_THRESHOLD
    system_prompt_reserve: int = 1_500
    tool_schema_reserve: int = 2_000
    output_reserve: int = 4_096

    def __post_init__(self) -> None:
        if not self.max_tokens or self.max_tokens <= 0:
            self.max_tokens = resolve_model_token_limit(self.model_name)

    @property
    def reserved_tokens(self) -> int:
        """Total tokens reserved for system instructions, schemas, and model output."""
        ratio_reserve = int(self.max_tokens * self.reserve_ratio)
        fixed_components = self.system_prompt_reserve + self.tool_schema_reserve + self.output_reserve
        # Use whichever is greater, but never exceed 60% of total tokens
        chosen_reserve = max(ratio_reserve, fixed_components)
        return min(chosen_reserve, int(self.max_tokens * 0.60))

    @property
    def available_tokens(self) -> int:
        """Tokens available for dynamic agent input context (observations, history, topology)."""
        return max(0, self.max_tokens - self.reserved_tokens)

    @property
    def compaction_trigger_tokens(self) -> int:
        """Token threshold at which proactive compaction must be triggered."""
        return int(self.available_tokens * self.compaction_threshold)

    def breakdown(self) -> dict[str, Any]:
        """Detailed accounting of context budget allocations."""
        return {
            "model_name": self.model_name,
            "max_tokens": self.max_tokens,
            "reserved_tokens": self.reserved_tokens,
            "available_tokens": self.available_tokens,
            "compaction_trigger_tokens": self.compaction_trigger_tokens,
            "reserve_ratio": self.reserve_ratio,
            "compaction_threshold": self.compaction_threshold,
        }


@dataclass
class ContextPayload:
    """Structured prompt inputs extracted from AssessmentState.

    Observations, research_refs, and findings contain bounded slices;
    full history remains intact in AssessmentState and EvidenceVault.
    """

    target: dict
    objective: dict
    available_tools: list
    discovered_assets: list[str]
    discovered_services: list[dict]
    observations: list[dict]        # recent/compacted slice only
    research_refs: list[dict]       # recent/compacted slice only
    findings: list[dict]
    action_history: list[str]
    blocked_actions: list[dict]
    current_strategy: str
    recovery: dict | None
    failure_diagnosis: dict | None
    observations_summary: str = ""  # compaction summary for older observations
    research_summary: str = ""      # compaction summary for older research refs
    compaction_iteration: int = 0   # number of times context has been compacted
    estimated_tokens: int = 0
    payload_size_bytes: int = 0
    compaction_reason: str = ""
    scope_summary: dict[str, Any] | None = None
    executed_actions: list[dict[str, Any]] = field(default_factory=list)


# ---------------------------------------------------------------------------
# ContextManager
# ---------------------------------------------------------------------------

class ContextManager:
    """Manages token budgets, context compaction, and observability for ARGUS.

    Thread-safety note: instances are scoped to a single planning node
    invocation and are not shared across concurrent execution threads.
    """

    def __init__(
        self,
        budget: ContextBudget,
        evidence_vault: Any = None,
        tracer: Any = None,
        logger_override: logging.Logger | None = None,
    ) -> None:
        self.budget = budget
        self.evidence_vault = evidence_vault
        self.tracer = tracer
        self._log = logger_override or logger

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    def build_payload(
        self,
        state: Mapping[str, Any],
        available_tools: list | None = None,
        max_recent_observations: int = 5,
        max_recent_research: int = 3,
        max_recent_findings: int = 10,
        scope_summary: dict[str, Any] | None = None,
    ) -> ContextPayload:
        """Build a ContextPayload from the current AssessmentState slice.

        Extracts windowed slices for observations and research_refs, generates
        summaries for older entries, sanitizes large observation data fields,
        and estimates total token usage and byte size.
        """
        all_observations: list[dict] = state.get("observations") or []
        all_research_refs: list[dict] = state.get("research_refs") or []
        all_findings: list[dict] = state.get("findings") or []

        # Observation window + summary
        obs_summary, recent_obs_raw = summarize_observations(
            all_observations, recent_count=max_recent_observations
        )

        # Sanitize any bulky raw fields in individual observations so large
        # tool outputs are never injected directly into the LLM context.
        recent_obs = self._sanitize_observations(recent_obs_raw)

        # Research window + summary
        research_summary, recent_research = self._summarize_research(
            all_research_refs, max_recent=max_recent_research
        )

        # Findings slice (keep most recent N for prompt; never drop from state)
        recent_findings = all_findings[-max_recent_findings:] if all_findings else []

        tools = (
            available_tools
            if available_tools is not None
            else (state.get("available_tools") or [])
        )

        payload = ContextPayload(
            target=state.get("target") or {},
            objective=state.get("assessment_objective") or {},
            available_tools=tools,
            discovered_assets=state.get("discovered_assets") or [],
            discovered_services=state.get("discovered_services") or [],
            observations=recent_obs,
            research_refs=recent_research,
            findings=recent_findings,
            action_history=state.get("action_history") or [],
            blocked_actions=state.get("blocked_actions") or [],
            current_strategy=state.get("current_strategy") or "",
            recovery=state.get("recovery"),
            failure_diagnosis=state.get("failure_diagnosis"),
            observations_summary=obs_summary,
            research_summary=research_summary,
            compaction_iteration=0,
            scope_summary=scope_summary,
            executed_actions=(state.get("executed_actions") or [])[-10:],
        )
        self._refresh_payload_metrics(payload)
        return payload

    def should_compact(self, payload: ContextPayload) -> bool:
        """Return True if the payload exceeds the compaction trigger threshold."""
        return payload.estimated_tokens > self.budget.compaction_trigger_tokens

    def compact(self, payload: ContextPayload, reason: str = "") -> ContextPayload:
        """Reduce context size by halving observation/research windows and
        compressing findings to lightweight summary references.

        CRITICAL: evidence_refs and the full findings list are NEVER discarded
        here — they remain intact in AssessmentState and EvidenceVault. Only the
        prompt-facing slice is shrunk.
        """
        # Halve observations window (keep most recent half)
        obs = payload.observations
        half = max(1, len(obs) // 2) if len(obs) > 1 else len(obs)
        compacted_obs = obs[-half:]
        dropped_obs = obs[:-half] if len(obs) > 1 else []
        extra_obs_summary = self._build_obs_drop_summary(dropped_obs)
        combined_obs_summary = " | ".join(
            filter(None, [payload.observations_summary, extra_obs_summary])
        )

        # Compress research refs (keep last 1-2)
        research = payload.research_refs
        keep_research_count = min(2, max(1, len(research)))
        keep_research = research[-keep_research_count:] if research else []
        dropped_research = research[:-keep_research_count] if len(research) > keep_research_count else []
        extra_research_summary = self._build_research_drop_summary(dropped_research)
        combined_research_summary = " | ".join(
            filter(None, [payload.research_summary, extra_research_summary])
        )

        # Compress findings to title+severity+affected_asset summaries for LLM prompt
        findings_for_prompt = self._compress_findings(payload.findings)

        compacted = ContextPayload(
            target=payload.target,
            objective=payload.objective,
            available_tools=payload.available_tools,
            discovered_assets=payload.discovered_assets,
            discovered_services=payload.discovered_services,
            observations=compacted_obs,
            research_refs=keep_research,
            findings=findings_for_prompt,
            action_history=payload.action_history,
            blocked_actions=payload.blocked_actions,
            current_strategy=payload.current_strategy,
            recovery=payload.recovery,
            failure_diagnosis=payload.failure_diagnosis,
            observations_summary=combined_obs_summary,
            research_summary=combined_research_summary,
            compaction_iteration=payload.compaction_iteration + 1,
            compaction_reason=reason or payload.compaction_reason,
            scope_summary=payload.scope_summary,
            executed_actions=payload.executed_actions[-5:],
        )
        self._refresh_payload_metrics(compacted)

        utilization_pct = (
            compacted.estimated_tokens / self.budget.available_tokens * 100
            if self.budget.available_tokens > 0
            else 0.0
        )
        self._log.info(
            "context_manager.compact: iter=%d obs=%d->%d research=%d->%d "
            "findings=%d->%d tokens=%d bytes=%d (%.1f%% of available budget)",
            compacted.compaction_iteration,
            len(obs),
            len(compacted_obs),
            len(research),
            len(keep_research),
            len(payload.findings),
            len(findings_for_prompt),
            compacted.estimated_tokens,
            compacted.payload_size_bytes,
            utilization_pct,
        )

        self._emit_compaction_trace(compacted)
        return compacted

    def compact_to_budget(
        self, payload: ContextPayload, max_passes: int = 3, reason: str = "budget_fit"
    ) -> ContextPayload:
        """Progressively compacts the payload until it fits under the compaction threshold
        or max_passes is reached.
        """
        curr = payload
        passes = 0
        while self.should_compact(curr) and passes < max_passes:
            passes += 1
            curr = self.compact(curr, reason=f"{reason}_pass_{passes}")
        return curr

    def classify_oversized_error(self, exc: Exception) -> str | None:
        """Deterministically classifies whether an error is HTTP 413 or context-length exceeded.

        Returns:
            "HTTP_413" for transport-level request size limits.
            "CONTEXT_LENGTH" for LLM model context window exhaustion.
            None for unrelated failures (e.g. 401, 500, network disconnects).
        """
        # Status code checking (e.g. BifrostAPIError, httpx.HTTPStatusError, etc.)
        status = getattr(exc, "status_code", None)
        if status is None:
            resp = getattr(exc, "response", None)
            if resp is not None:
                status = getattr(resp, "status_code", None)

        if status == 413:
            return "HTTP_413"

        err_body = str(getattr(exc, "body", "") or "").lower()
        err_msg = str(getattr(exc, "message", "") or str(exc)).lower()
        full_text = f"{err_body} {err_msg}"

        if "413" in full_text or "payload too large" in full_text or "entity too large" in full_text:
            return "HTTP_413"

        context_length_markers = (
            "context_length_exceeded",
            "context length",
            "maximum context",
            "too many tokens",
            "token limit",
            "prompt is too long",
            "input is too long",
            "reduce your prompt",
            "max_tokens exceeded",
            "model_context_window_exceeded",
        )
        if any(marker in full_text for marker in context_length_markers):
            return "CONTEXT_LENGTH"

        return None

    def store_compaction_snapshot(
        self, state: Mapping[str, Any], payload: ContextPayload, reason: str = "budget_threshold"
    ) -> str | None:
        """Persist a pre-compaction payload snapshot to the EvidenceVault.

        Returns the evidence_id on success, or None on failure / no vault.
        """
        if self.evidence_vault is None:
            return None

        assessment_id: str = state.get("assessment_id") or "unknown"
        try:
            snapshot: dict = {
                "assessment_id": assessment_id,
                "compaction_iteration": payload.compaction_iteration,
                "compaction_reason": reason,
                "estimated_tokens": payload.estimated_tokens,
                "payload_size_bytes": payload.payload_size_bytes,
                "budget_available_tokens": self.budget.available_tokens,
                "observations_count": len(payload.observations),
                "research_refs_count": len(payload.research_refs),
                "findings_count": len(payload.findings),
                "observations_summary": payload.observations_summary,
                "research_summary": payload.research_summary,
                "timestamp": datetime.now(tz=timezone.utc).isoformat(),
            }
            json_content: str = json.dumps(snapshot, default=str, indent=2)

            result = self.evidence_vault.store_artifact(
                assessment_id=assessment_id,
                tool_name="context_compaction",
                raw_content=json_content,
                cmd=f"context_manager.compact (reason={reason})",
                metadata={
                    "compaction_iteration": payload.compaction_iteration,
                    "compaction_reason": reason,
                    "estimated_tokens": payload.estimated_tokens,
                    "payload_size_bytes": payload.payload_size_bytes,
                    "model_name": self.budget.model_name,
                },
            )
            evidence_id: str | None = None
            if isinstance(result, str):
                evidence_id = result
            elif hasattr(result, "evidence_id"):
                evidence_id = getattr(result, "evidence_id", None)
            elif isinstance(result, dict):
                evidence_id = result.get("evidence_id")
            self._log.debug(
                "context_manager: compaction snapshot stored evidence_id=%s reason=%s",
                evidence_id,
                reason,
            )
            return evidence_id
        except Exception:  # noqa: BLE001
            self._log.warning(
                "context_manager: failed to store compaction snapshot for %s",
                assessment_id,
                exc_info=True,
            )
            return None

    def log_budget_metrics(
        self, state: Mapping[str, Any], payload: ContextPayload, iteration: int
    ) -> None:
        """Emit token-budget and payload telemetry via Python logging and optional tracer."""
        utilization = (
            payload.estimated_tokens / self.budget.available_tokens
            if self.budget.available_tokens > 0
            else 0.0
        )
        self._log.info(
            "context_budget | iter=%d tokens_estimated=%d payload_bytes=%d available=%d "
            "utilization=%.2f%% compaction_count=%d obs=%d research=%d findings=%d",
            iteration,
            payload.estimated_tokens,
            payload.payload_size_bytes,
            self.budget.available_tokens,
            utilization * 100,
            payload.compaction_iteration,
            len(payload.observations),
            len(payload.research_refs),
            len(payload.findings),
        )

        # Optional tracer emission — best-effort, never raises
        if self.tracer is not None:
            try:
                client = getattr(self.tracer, "client", getattr(self.tracer, "_client", None))
                if client is not None and hasattr(client, "event"):
                    client.event(
                        name="context_budget_metrics",
                        input={
                            "iteration": iteration,
                            "tokens_estimated": payload.estimated_tokens,
                            "payload_size_bytes": payload.payload_size_bytes,
                            "available_tokens": self.budget.available_tokens,
                            "utilization": utilization,
                            "compaction_count": payload.compaction_iteration,
                            "model_name": self.budget.model_name,
                        },
                    )
            except Exception:  # noqa: BLE001
                self._log.debug("context_manager: tracer metric emission failed", exc_info=True)

    def estimate_prompt_tokens(self, prompt_text: str) -> int:
        """Estimate the token count of a rendered prompt string."""
        return estimate_tokens(prompt_text)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    @staticmethod
    def _sanitize_observations(observations: list[dict[str, Any]]) -> list[dict[str, Any]]:
        """Ensures observations passed to LLM context do not carry massive raw dumps.

        Large string fields in observation data are capped, leaving the full output
        safely stored in the EvidenceVault referenced by raw_evidence_id.
        """
        sanitized_list = []
        for obs in observations:
            obs_copy = dict(obs)
            data = obs_copy.get("data")
            if isinstance(data, dict):
                sanitized_data = {}
                ev_id = obs_copy.get("raw_evidence_id") or "vault"
                for k, v in data.items():
                    if isinstance(v, str) and len(v) > MAX_OBSERVATION_FIELD_CHARS:
                        sanitized_data[k] = (
                            f"{v[:MAX_OBSERVATION_FIELD_CHARS]}... "
                            f"[truncated; see evidence {ev_id}]"
                        )
                    else:
                        sanitized_data[k] = v
                obs_copy["data"] = sanitized_data
            sanitized_list.append(obs_copy)
        return sanitized_list

    @staticmethod
    def _summarize_research(
        research_refs: list[dict], max_recent: int
    ) -> tuple[str, list[dict]]:
        """Partition research refs into older (summarised) and recent (verbatim)."""
        if len(research_refs) <= max_recent:
            return "", research_refs

        older = research_refs[:-max_recent]
        recent = research_refs[-max_recent:]

        queries = [r.get("query") or r.get("title") or "unknown" for r in older]
        summary = f"[Summarized {len(older)} prior research refs]: queries={queries}"
        return summary, recent

    @staticmethod
    def _build_obs_drop_summary(dropped: list[dict]) -> str:
        if not dropped:
            return ""
        obs_types: dict[str, int] = {}
        ports_seen: set[str] = set()
        for obs in dropped:
            otype = obs.get("observation_type") or obs.get("type") or "unknown"
            obs_types[otype] = obs_types.get(otype, 0) + 1
            if "port" in obs and obs["port"]:
                ports_seen.add(str(obs["port"]))
        parts = [f"{v} {k}(s)" for k, v in sorted(obs_types.items())]
        summary = f"[Compacted {len(dropped)} more observations]: {', '.join(parts)}"
        if ports_seen:
            summary += f"; ports observed: {', '.join(sorted(ports_seen))}"
        return summary

    @staticmethod
    def _build_research_drop_summary(dropped: list[dict]) -> str:
        if not dropped:
            return ""
        queries = [r.get("query") or r.get("title") or "unknown" for r in dropped]
        return f"[Compacted {len(dropped)} research refs]: {queries}"

    @staticmethod
    def _compress_findings(findings: list[dict]) -> list[dict]:
        """Compress findings to title+severity+affected_asset for the LLM prompt.

        Returns lightweight summary dicts. Full finding objects are NEVER
        discarded from AssessmentState. Critical and High severity findings
        are prioritized.
        """
        compressed = []
        for f in findings:
            title = f.get("title") or f.get("name") or "Unknown Finding"
            severity = f.get("severity") or f.get("risk") or "UNKNOWN"
            affected = f.get("affected_asset") or f.get("host") or f.get("url") or ""
            evidence_id = f.get("evidence_id") or f.get("proof_evidence_id")
            finding_summary: dict[str, Any] = {
                "title": title,
                "severity": str(severity).upper(),
                "affected_asset": affected,
                "_compressed": True,
            }
            if evidence_id:
                finding_summary["evidence_id"] = evidence_id
            compressed.append(finding_summary)

        # Sort so CRITICAL and HIGH severity findings appear first in the prompt slice
        severity_order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4, "UNKNOWN": 5}
        compressed.sort(key=lambda x: severity_order.get(x["severity"], 99))
        return compressed

    def _refresh_payload_metrics(self, payload: ContextPayload) -> None:
        """Computes and updates estimated_tokens and payload_size_bytes."""
        parts = [
            json.dumps(payload.target, default=str),
            json.dumps(payload.objective, default=str),
            json.dumps(payload.available_tools, default=str),
            json.dumps(payload.discovered_assets, default=str),
            json.dumps(payload.discovered_services, default=str),
            json.dumps(payload.observations, default=str),
            json.dumps(payload.research_refs, default=str),
            json.dumps(payload.findings, default=str),
            json.dumps(payload.action_history, default=str),
            json.dumps(payload.blocked_actions, default=str),
            payload.current_strategy,
            json.dumps(payload.recovery, default=str) if payload.recovery else "",
            json.dumps(payload.failure_diagnosis, default=str) if payload.failure_diagnosis else "",
            payload.observations_summary,
            payload.research_summary,
            json.dumps(payload.scope_summary, default=str) if payload.scope_summary else "",
            json.dumps(payload.executed_actions, default=str) if payload.executed_actions else "",
        ]
        joined = "".join(parts)
        payload.estimated_tokens = estimate_tokens(joined)
        payload.payload_size_bytes = len(joined.encode("utf-8"))

    def _emit_compaction_trace(self, payload: ContextPayload) -> None:
        """Best-effort compaction event to tracer."""
        if self.tracer is None:
            return
        try:
            client = getattr(self.tracer, "client", getattr(self.tracer, "_client", None))
            if client is not None and hasattr(client, "event"):
                client.event(
                    name="context_compaction",
                    input={
                        "compaction_iteration": payload.compaction_iteration,
                        "compaction_reason": payload.compaction_reason,
                        "estimated_tokens": payload.estimated_tokens,
                        "payload_size_bytes": payload.payload_size_bytes,
                        "model_name": self.budget.model_name,
                    },
                )
        except Exception:  # noqa: BLE001
            self._log.debug("context_manager: tracer compaction event failed", exc_info=True)


# ---------------------------------------------------------------------------
# Canonical Prompt Builder from ContextPayload
# ---------------------------------------------------------------------------

def format_planning_prompt_from_payload(payload: ContextPayload) -> str:
    """Builds the canonical planning prompt from a pre-built ContextPayload (DP-02).

    Uses the windowed, compacted, and sanitized slices inside the payload.
    """
    return format_planning_prompt(
        target=payload.target,
        objective=payload.objective,
        available_tools=payload.available_tools,
        discovered_assets=payload.discovered_assets,
        discovered_services=payload.discovered_services,
        observations=payload.observations,
        research_refs=payload.research_refs,
        findings=payload.findings,
        action_history=payload.action_history,
        blocked_actions=payload.blocked_actions,
        current_strategy=payload.current_strategy,
        recovery=payload.recovery,
        failure_diagnosis=payload.failure_diagnosis,
        obs_summary_override=payload.observations_summary,
        research_summary_override=payload.research_summary,
        scope_summary=payload.scope_summary,
        executed_actions=payload.executed_actions,
    )


# ---------------------------------------------------------------------------
# State integration helper
# ---------------------------------------------------------------------------

def build_context_summary_for_state(
    state: Mapping[str, Any], payload: ContextPayload
) -> dict[str, Any]:
    """Build a dict suitable for storing as ``context_summary`` in AssessmentState.

    This snapshot is persisted in checkpoints to preserve compaction metadata
    for debugging, audit, and reporting without bloating graph state.
    """
    return {
        "compaction_iteration": payload.compaction_iteration,
        "compaction_reason": payload.compaction_reason,
        "observations_summary": payload.observations_summary,
        "research_summary": payload.research_summary,
        "estimated_tokens": payload.estimated_tokens,
        "payload_size_bytes": payload.payload_size_bytes,
        "active_observations_count": len(payload.observations),
        "active_research_count": len(payload.research_refs),
        "active_findings_count": len(payload.findings),
        "timestamp": datetime.now(tz=timezone.utc).isoformat(),
    }
