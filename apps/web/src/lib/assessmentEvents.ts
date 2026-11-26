/**
 * SSE event contract for the ARGUS live assessment stream.
 *
 * Keep this list in sync with the backend emitters in:
 *   - apps/api/runner.py
 *   - apps/api/routers/assessments.py
 *
 * `EventSource` has no wildcard listener, so every named event emitted by the
 * server must be registered explicitly. An incomplete list silently drops
 * events from the UI.
 */
export const ASSESSMENT_EVENT_NAMES = [
  // Lifecycle, queue and scope
  "assessment_created",
  "assessment_queued",
  "assessment_requeued",
  "mode_selected",
  "preflight",
  "scope_confirmed",
  "scope_validated",
  "assessment_started",
  "assessment_paused",
  "assessment_resumed",
  "cancel_requested",
  "assessment_completed",
  "assessment_failed",
  // Recon, planning and policy
  "recon_started",
  "recon_completed",
  "planning_started",
  "research_intel",
  "action_proposed",
  "action_approved",
  "action_blocked",
  "replan",
  "diagnosis",
  "recovery_started",
  // Tool execution
  "tool_started",
  "tool_completed",
  "tool_failed",
  "tool_output",
  // Discovery and verification
  "observation_discovered",
  "service_discovered",
  "verification_started",
  "verification_layer",
  "finding_confirmed",
  "finding_verified",
  "finding_rejected",
  "completion_check",
  // Reporting and observability
  "report_generated",
  "langfuse_trace_linked",
  "node_transition",
  // Stream control
  "replay_started",
  "replay_complete",
  "stream_closed",
] as const;

export type AssessmentEventType = (typeof ASSESSMENT_EVENT_NAMES)[number];

/**
 * Only the server-generated `stream_closed` event means the assessment can no
 * longer produce telemetry. `assessment_failed` is *not* final: a failed run
 * can be resumed (manually or by the durable worker), which emits further
 * events.
 */
export const STREAM_END_EVENTS = new Set<string>(["stream_closed"]);

/**
 * Mirrors `core.errors.RESUMABLE_FAILURE_CODES`. While a run is in one of these
 * failure states we keep polling so an externally triggered resume re-opens the
 * stream.
 */
export const RESUMABLE_FAILURE_CODES = new Set<string>([
  "LLM_QUOTA_EXHAUSTED",
  "LLM_UNREACHABLE",
  "TOOL_TIMEOUT",
  "UNKNOWN",
]);