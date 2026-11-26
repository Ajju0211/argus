# ARGUS LangGraph Flow Remediation Plan

> **Scope:** Comprehensive fix plan for Prompt & Tool Calling, Adaptive Recovery, and LangGraph Execution Loop defects identified across `engine/`, `integrations/bifrost/`, `packages/contracts/`, and `apps/api/`.
> **Date:** 2026-11-18
> **Status:** Implemented & Verified

---

## 1. Executive Summary & Priority Matrix

This plan resolves **13 verified defects** across ARGUS's 13-node LangGraph assessment loop. Fixes are grouped into four sequential phases ordered by blast radius and dependency:

| Priority | ID | Area | Issue Summary | Primary Files |
| :--- | :--- | :--- | :--- | :--- |
| **P0** | **LG-01** | Graph Loop | Missing LangGraph `recursion_limit` crashes runs at iteration 4 (`GraphRecursionError`) | `engine/graph.py`, `apps/api/runner.py` |
| **P0** | **LG-02** | Prompting | `SYSTEM_PROMPT` is never sent to the LLM (`BifrostModelGateway` omits `system_prompt`) | `integrations/bifrost/bifrost_client.py`, `engine/prompts.py` |
| **P0** | **LG-03** | Failover | Heuristic failover in `plan_action_node` crashes with `ValidationError` (`reasoning` vs `rationale`, missing `template` for `nuclei`) | `engine/graph.py` |
| **P0** | **LG-04** | Recovery | `failure_diagnosis` is never cleared on tool success, poisoning all subsequent prompts | `engine/graph.py`, `engine/prompts.py` |
| **P0** | **LG-05** | Recovery | Substring `"127" in text_lower` misclassifies any `127.0.0.1` error as `TOOL_MISSING` | `engine/nodes/diagnose_failure.py` |
| **P1** | **LG-06** | Recovery | Contradictions between `diagnose_failure.py` and `recovery.py` neutralize `NON_RECOVERABLE_TARGET_DOWN` and ignore `retryable: False` | `engine/nodes/diagnose_failure.py`, `engine/recovery.py`, `engine/graph.py` |
| **P1** | **LG-07** | Recovery | Transient retry + backoff (`TIMEOUT`/`RATE_LIMIT`/`SERVICE_UNAVAILABLE`) is blocked by `action_history` and Rule 2 | `engine/graph.py` |
| **P1** | **LG-08** | Recovery | `retry_counts_by_action` uses unique `action_id` instead of fingerprint (guard never triggers) and `ToolSelector` misparses it | `engine/graph.py`, `engine/recovery.py`, `engine/planning/selector.py` |
| **P1** | **LG-09** | Recovery | Policy denials, duplicate/unknown-tool rejections, and recon failures bypass `adaptive_recovery`; `replan_count` is never bounded | `engine/graph.py`, `engine/nodes/evaluate_completion.py` |
| **P1** | **LG-10** | Recovery | Off-by-one `max_consecutive_failures` mismatch (`>` vs `>=`) and skipped duration/failure guards for `success_criteria` objectives | `engine/recovery.py`, `engine/nodes/evaluate_completion.py` |
| **P1** | **LG-11** | Tooling / Prompt | `ToolSelector` never receives `scope` (`allowed_categories` filter bypassed); planner prompt lacks scope constraints and readable executed-action history | `engine/planning/selector.py`, `engine/graph.py`, `engine/prompts.py`, `engine/context_manager.py` |
| **P2** | **LG-12** | Bifrost / Tool Calling | `BifrostClient` swallows `ValidationError` into `BifrostAPIError(200, "HTTP 200")`, hardcodes invalid Groq fallback model IDs, and lacks native tool calling / schema feedback | `integrations/bifrost/bifrost_client.py` |
| **P2** | **LG-13** | Budgets | `max_model_calls` is never enforced in `evaluate_completion.py` and internal retries are omitted from `model_calls_used` | `engine/graph.py`, `engine/nodes/evaluate_completion.py` |

---

## 2. Phase 1 — P0 Critical Crashes & Dead Wiring

> **Goal:** Eliminate immediate runtime crashes, restore the system prompt, and stop stale/misclassified error states from corrupting every run.

### LG-01: Configure LangGraph `recursion_limit` Dynamically
- **Files & Lines:**
  - `engine/graph.py` (`AssessmentOrchestrator.run`, lines 2840–2850)
  - `apps/api/runner.py` (`AssessmentRunner._execute_graph`, line 584)
- **Root Cause:** Neither `graph.stream(...)` nor `graph.invoke(...)` passes `config={"recursion_limit": ...}`. LangGraph defaults to 25 supersteps. Startup consumes 6 nodes (`validate_scope` → `preflight` → `environment_discovery` → `connectivity_setup` → `recon` → `normalize_observations`), and each loop iteration consumes up to 5 nodes (`plan_action` → `policy_gate` → `execute_tool` → `verify_finding`/`adaptive_recovery` → `evaluate_completion`). Iteration 4 reaches 26 steps and crashes with `GraphRecursionError`.
- **Fix Design:**
  1. Add a helper method `AssessmentOrchestrator.compute_recursion_limit(max_iterations: int) -> int`:
     ```python
     # 6 startup nodes + 5 nodes per iteration + 2 terminal/buffer nodes per iteration + safety margin
     return max(50, 10 + (max_iterations * 6) + 10)
     ```
  2. Pass `config={"recursion_limit": recursion_limit}` to both `self.graph.stream(...)` and `self.graph.invoke(...)` in `engine/graph.py`.
  3. Pass the same computed `config={"recursion_limit": ...}` to `orchestrator.graph.stream(...)` in `apps/api/runner.py:584`.
- **Acceptance Criteria:** An assessment configured with `max_iterations=20` executes all 20 iterations and reaches `report` without raising `GraphRecursionError`.

---

### LG-02: Wire `SYSTEM_PROMPT` into `BifrostModelGateway`
- **Files & Lines:**
  - `integrations/bifrost/bifrost_client.py` (`BifrostModelGateway`, lines 494–534)
  - `engine/prompts.py` (`SYSTEM_PROMPT`, lines 10–36)
- **Root Cause:** `BifrostModelGateway.__call__` calls `self.client.complete_structured(prompt, AssessmentDecision)` without passing `system_prompt`. `SYSTEM_PROMPT` is never imported or sent anywhere.
- **Fix Design:**
  1. Update `BifrostModelGateway.__init__` and `create_bifrost_model_gateway` to accept `system_prompt: str | None = None`, defaulting to `engine.prompts.SYSTEM_PROMPT` when omitted (or inject `SYSTEM_PROMPT` from `AssessmentOrchestrator.__init__` at `engine/graph.py:265` to avoid circular imports between `integrations/` and `engine/`).
  2. Pass `system_prompt=self.system_prompt` in both `asyncio.run(self.client.complete_structured(prompt, AssessmentDecision, system_prompt=self.system_prompt))` branches in `BifrostModelGateway.__call__`.
  3. Update `ContextManager._refresh_payload_metrics` (`engine/context_manager.py`) or `ContextBudget.system_prompt_reserve` to verify the actual `SYSTEM_PROMPT` + schema token overhead fits accurately within the reserved budget.
- **Acceptance Criteria:** Outgoing Bifrost `/chat/completions` payloads contain `messages[0]["role"] == "system"` starting with `SYSTEM_PROMPT` followed by `JSON SCHEMA INSTRUCTIONS`.

---

### LG-03: Fix Heuristic Failover `ValidationError` Crash & Invalid `nuclei` Args
- **Files & Lines:**
  - `engine/graph.py` (`plan_action_node` failover block, lines 1360–1415)
  - `packages/contracts/actions.py` (`AssessmentDecision`, lines 156–177)
- **Root Cause:**
  1. Line 1396 passes `reasoning=...` instead of `rationale=...` to `AssessmentDecision` (which has `extra="forbid"` and required `rationale`).
  2. Lines 1403–1411 omit the required `rationale` field on `DecisionType.OBJECTIVE_ACHIEVED`.
  3. Line 1374 builds `nuclei` args without the mandatory `template` field (`NucleiArgs.template: str`), causing immediate validation failure.
- **Fix Design:**
  1. Replace `reasoning=...` with `rationale=...` at line 1396.
  2. Add `rationale="..."` to both `OBJECTIVE_ACHIEVED` fallback decisions at lines 1403–1411.
  3. For `c_tool == "nuclei"` in heuristic failover: fetch pinned templates via `_pinned_nuclei_templates()` (or `get_pinned_registry_templates()`); if a pinned template is available, populate `"template": chosen_template`, otherwise skip `nuclei` and move to the next candidate tool (e.g., `http_probe` or `zap`).
  4. Wrap heuristic proposal construction in defensive error handling so a malformed candidate skips to the next candidate instead of crashing the graph.
- **Acceptance Criteria:** Simulated LLM gateway outage triggers heuristic failover cleanly, produces a schema-valid `AssessmentDecision`, and executes a valid fallback tool without raising `ValidationError`.

---

### LG-04: Clear `failure_diagnosis` When a Subsequent Tool Succeeds
- **Files & Lines:**
  - `engine/graph.py` (`execute_tool_node` success path, lines 1958–2001)
  - `engine/prompts.py` (`format_planning_prompt`, lines 210–227)
- **Root Cause:** On tool success, `execute_tool_node` resets `recovery["last_error"] = None` etc., but never clears `state["failure_diagnosis"]`. Because `prompts.py:211` checks `if last_error or failure_diagnosis:`, every future prompt displays stale recovery warnings (`Last Failed Tool: unknown`, `Last Error: unknown`, old diagnosis).
- **Fix Design:**
  1. Add `"failure_diagnosis": None` to `updates` in `execute_tool_node` on `retcode == 0` (`engine/graph.py:1982–2001`).
  2. In `engine/prompts.py:211`, render the `RECENT FAILURE & RECOVERY CONTEXT` section only when `last_error` is truthy OR `failure_diagnosis` is present and active, and omit placeholder `"unknown"` lines when a field is `None`.
- **Acceptance Criteria:** After a tool fails and a subsequent recovery action succeeds, the next planning prompt does **not** contain `RECENT FAILURE & RECOVERY CONTEXT`.

---

### LG-05: Eliminate Substring Collisions in `diagnose_failure.py`
- **Files & Lines:**
  - `engine/nodes/diagnose_failure.py` (`classify_action_failure`, lines 56–160)
- **Root Cause:** Checking `"127" in text_lower` matches any IP address containing `127` (especially `127.0.0.1`!), misclassifying localhost connection/timeout/argument errors as `DIAGNOSIS_TOOL_MISSING`. Checking raw `"401"`, `"403"`, `"429"` across arbitrary stdout/stderr also causes false positives on ports, sizes, or timestamps.
- **Fix Design:**
  1. Remove `"127" in text_lower`. Match `TOOL_MISSING` strictly on `exit_code == 127`, or explicit shell/runner phrases (`"exit code 127"`, `"returned code 127"`, `"command not found"`, `"executable file not found"`, `"is not installed"`, `"is not registered in toolregistry"`, or `f"{tool_name}: not found"`).
  2. Use word-boundary / HTTP-context regexes for HTTP status codes:
     - Rate limit: `r"\b(?:http[/\s]*1\.[01]\s+)?429\b"` or `"status 429"`, `"rate limit"`, `"too many requests"`.
     - Auth required: `r"\b(?:http[/\s]*1\.[01]\s+)?(?:401|403)\b"` or `"status 401"`, `"status 403"`, `"unauthorized"`, `"forbidden"`, `"credentials required"`, `"auth required"`, `"login required"`.
  3. Prioritize checking `signal` and `stderr` before noisy `stdout` when classifying execution errors, so raw HTML/JSON tool output does not hijack error classification.
- **Acceptance Criteria:** `"Connection refused to http://127.0.0.1:8080"` classifies as `SERVICE_UNAVAILABLE` (not `TOOL_MISSING`); `"Invalid arguments for target http://127.0.0.1:8080"` classifies as `INVALID_ARGUMENTS`.

---

## 3. Phase 2 — Recovery & Failure-Handling Alignment (P1)

> **Goal:** Make failure classification, retry limits, backoff retries, policy denials, and completion guards consistent and deterministic.

### LG-06: Align `diagnose_failure.py`, `recovery.py`, and `adaptive_recovery_node`
- **Files & Lines:**
  - `engine/nodes/diagnose_failure.py` (lines 9–170)
  - `engine/recovery.py` (lines 19–71, 122–150)
  - `engine/graph.py` (`adaptive_recovery_node`, lines 2532–2605)
- **Root Cause:**
  1. DNS/host-unreachable errors (`host unreachable`, `no route to host`, `could not resolve`, `name or service not known`, `dns failure`) are classified as `NON_RECOVERABLE_TARGET_DOWN` in `recovery.py:126–133`, but overridden by `diagnose_failure.py:123` (`SERVICE_UNAVAILABLE` → `RECOVERABLE_SERVICE_UNAVAILABLE`).
  2. `diagnose_failure.py` sets `retryable: False` for `TOOL_MISSING`, `AUTH_REQUIRED`, and `NO_FINDING`, which `adaptive_recovery_node` ignores.
- **Fix Design:**
  1. Add a distinct `DIAGNOSIS_TARGET_UNREACHABLE = "TARGET_UNREACHABLE"` classification in `diagnose_failure.py` for DNS/routing failures (`host unreachable`, `no route to host`, `could not resolve`, `name or service not known`, `dns failure`) with `retryable: False`, and map it in `recovery._DIAGNOSIS_TO_FAILURE_TYPE` to `FailureType.NON_RECOVERABLE_TARGET_DOWN`. Keep `"connection refused"` as `DIAGNOSIS_SERVICE_UNAVAILABLE` (`retryable: True`, recoverable with backoff/fallback).
  2. Clarify semantics of `retryable` vs `fallback_viable`:
     - `retryable: False` on `TOOL_MISSING`, `AUTH_REQUIRED`, `NO_FINDING` means *"do not retry the **same** tool/endpoint"*, NOT *"abort the entire assessment"*, as long as fallback capabilities exist and `consecutive_failures` is within bounds.
     - Add an explicit boolean `"can_fallback": bool` (or `"terminal": bool`) to the diagnosis dict so `adaptive_recovery_node` honors `terminal=True` (e.g. `TARGET_UNREACHABLE`, `SCOPE_EXPIRED`, `CANCELLED`) immediately without relying on accidental mapping overrides.
- **Acceptance Criteria:** DNS/host-unreachable errors terminate immediately with `NON_RECOVERABLE_TARGET_DOWN`; `TOOL_MISSING` steers to an alternative tool without retrying the missing binary; `connection refused` triggers bounded backoff/fallback.

---

### LG-07: Make Transient Error Retries After Backoff Actually Work
- **Files & Lines:**
  - `engine/graph.py` (`plan_action_node` lines 1561–1610, `execute_tool_node` lines 1909–1956)
- **Root Cause:** `plan_action_node` records `action.fingerprint()` in `action_history` **before** execution (`L1607`) and never removes it on failure. Combined with Rule 2 (`L1582–1602`), a timed-out or rate-limited action can never be retried even after `adaptive_recovery_node` sleeps for exponential backoff.
- **Fix Design:**
  1. Define transient failure types explicitly:
     ```python
     TRANSIENT_FAILURE_TYPES = frozenset({
         FailureType.RECOVERABLE_TIMEOUT,
         FailureType.RECOVERABLE_RATE_LIMIT,
         FailureType.RECOVERABLE_SERVICE_UNAVAILABLE,
     })
     ```
  2. **Move `action_history` fingerprint insertion** from `plan_action_node` to `execute_tool_node` **on success** (or on **non-transient** failure), OR if kept in `plan_action_node`, allow a fingerprint already in `action_history` to proceed when:
     - `last_act` failed with a `failure_type in TRANSIENT_FAILURE_TYPES`, AND
     - `retry_counts_by_action.get(fp, 0) <= 2` (bounded by per-action retry cap).
  3. Similarly update Rule 2 (`engine/graph.py:1582–1602`): only block identical parameters to the immediately preceding failed action when the failure was **non-transient** (e.g., `RECOVERABLE_INVALID_ARGS`, `RECOVERABLE_TOOL_MISSING`, `RECOVERABLE_AUTH_REQUIRED`, `RECOVERABLE_EMPTY_OUTPUT`) OR when the per-action retry limit (`retry_counts_by_action[fp] >= 2`) has been reached.
  4. Verify `EvidenceVault.find_artifact_by_cmd_or_action` (`core/evidence/evidence_vault.py:186`) continues ignoring `retcode != 0` artifacts so transient retries actually execute the tool fresh.
- **Acceptance Criteria:** A tool failing with HTTP 429 or exit code 124 (timeout) backs off in `adaptive_recovery_node`, is permitted up to 2 retries of the same command, executes fresh, and stops retrying once the per-action cap is hit. A tool failing with `INVALID_ARGUMENTS` is still blocked from repeating identical args.

---

### LG-08: Fix `retry_counts_by_action` Keying & `ToolSelector` Failure Parsing
- **Files & Lines:**
  - `engine/graph.py` (`execute_tool_node` lines 1917–1942, `adaptive_recovery_node` lines 2552–2564)
  - `engine/recovery.py` (`apply_adaptive_recovery`, lines 162–201)
  - `engine/planning/selector.py` (`ToolSelector.shortlist`, lines 98–121)
- **Root Cause:** `adaptive_recovery_node` keys `retry_counts_by_action` by `action_id` (made unique per call by `_ensure_unique_action_id`), so counts never exceed `1` and the `> 2` per-action retry cap never triggers. Meanwhile `ToolSelector` parses keys expecting `"<tool_name>:..."`.
- **Fix Design:**
  1. Compute a stable semantic key in `execute_tool_node` (and store it as `"action_fingerprint"` on `failed_action` and `"last_failed_fingerprint"` in `RecoveryState`):
     ```python
     action_key = f"{proposal.tool_name}:{proposal.fingerprint()}"
     ```
  2. Pass `action_fingerprint=action_key` to `apply_adaptive_recovery(...)` in `adaptive_recovery_node`.
  3. Now:
     - Repeated failures of the same tool + target + args increment the **same** key (`"nuclei:a1b2c3d4..."`), making `retry_counts[action_key] > 2` in `recovery.py:189` actually trigger!
     - `ToolSelector` (`selector.py:102`: `act_key.split(":")[0]`) extracts `"nuclei"` accurately, properly penalizing failing tools.
  4. Prevent double-counting in `ToolSelector` (`selector.py:98–121`): deduplicate or use `max(retry_map_count, executed_actions_failed_count)` per tool instead of summing both maps (which currently doubles the penalty when both are populated).
- **Acceptance Criteria:** Repeating the same failing action increments `retry_counts_by_action["<tool>:<fp>"]` to 1 → 2 → 3 and triggers the per-action cap; `ToolSelector` penalizes the failing tool accurately without double-counting.

---

### LG-09: Route Rejections / Policy Denials Through Bounded Recovery & Enforce `replan_count`
- **Files & Lines:**
  - `engine/graph.py` (`plan_action_node` lines 1529–1602, `policy_gate_node` lines 1720–1730, `recon_node` lines 909–944, conditional edges lines 2750–2808)
  - `engine/state.py` (`RecoveryState` / `AssessmentState`)
  - `engine/nodes/evaluate_completion.py`
- **Root Cause:**
  1. `policy_gate` denials and `plan_action` rejections (unknown tool, duplicate action) jump straight to `evaluate_completion` → `plan_action` with zero failure counting, causing infinite loops up to `max_iterations`.
  2. Duplicate rejection unconditionally overwrites `current_strategy = "CVE_VERIFICATION"` even during recon/enumeration.
  3. `replan_count` is incremented in `diagnose_failure_node` but never checked as a bound.
  4. `recon_node` failures never pass through `adaptive_recovery`.
- **Fix Design:**
  1. **Policy denials & planner rejections:**
     - Track a bounded `consecutive_blocks` counter (or increment `recovery.consecutive_failures` / `replan_count`) when `policy_gate_node` denies an action or `plan_action_node` rejects a duplicate/unknown tool, and populate structured feedback in `recovery` (`last_error=denial_reason`, `last_failed_tool=...`, `last_failure_type=...`) so the next planning prompt explicitly explains **why** the proposal was rejected.
     - Route `policy_gate` denials either through `adaptive_recovery` (making `DIAGNOSIS_SCOPE_BLOCKED` reachable, while keeping `SCOPE_BLOCKED` recoverable-by-pivot rather than immediately fatal on the first denial, capped at e.g. 3 consecutive denials) or enforce a hard `max_consecutive_blocks = 3` guard in `evaluate_completion`.
  2. **Preserve strategy on duplicate rejection:** Remove hardcoded `"current_strategy": "CVE_VERIFICATION"` at `engine/graph.py:1576` and `1600`. Instead, advance strategy only when appropriate (e.g., `INITIAL_RECON` → `SERVICE_ENUMERATION` if services exist, `SERVICE_ENUMERATION` → `CVE_VERIFICATION` if web/services are already enumerated) or keep the current strategy while giving the planner explicit rejection feedback.
  3. **Enforce `max_replan_count`:** Add `max_replans: int = 8` (configurable via settings/budget) and check `replan_count >= max_replans` in `adaptive_recovery_node` / `evaluate_completion` so alternating failure-success-failure thrashing cannot run indefinitely.
  4. **Recon failure visibility:** If `recon_node` fails (`last_retcode != 0` and no services/assets discovered), either route `recon` conditionally to `adaptive_recovery` or let `normalize_observations` populate `failure_diagnosis` so the first `plan_action` call has full recovery context.
- **Acceptance Criteria:** Repeated policy denials or duplicate proposals terminate cleanly after 3 consecutive blocks instead of spinning for 20 iterations; `current_strategy` is not clobbered to `CVE_VERIFICATION` during recon; `replan_count` cap stops thrashing loops.

---

### LG-10: Unify `max_consecutive_failures`, `success_criteria` Guards, and `recovery_pending`
- **Files & Lines:**
  - `engine/recovery.py` (`apply_adaptive_recovery`, line 181)
  - `engine/graph.py` (`adaptive_recovery_node`, lines 2566–2581)
  - `engine/nodes/evaluate_completion.py` (lines 123, 147–204, 449–493, 512–522)
- **Root Cause:**
  1. Off-by-one: `apply_adaptive_recovery` uses `new_consecutive > rec.max_consecutive_failures` (stops on 4th failure), while `evaluate_completion` uses `consecutive_failures >= max_consecutive_failures` (stops on 3rd failure) and unconditionally returns `outcome="FAILED"` even when confirmed findings exist (losing `PARTIAL_SUCCESS`).
  2. When `has_explicit_criteria` is `True`, `evaluate_completion` skips duration timeout (`max_duration_seconds`) and `consecutive_failures` checks completely.
  3. `recovery_pending` is only checked in `autonomous_pentest`, not in `success_criteria` or other objectives, and can get stuck `True` if the planner responds to a failure with `RESEARCH_INTEL` or a blocked action instead of an executable tool.
- **Fix Design:**
  1. **Single threshold (`>=`) everywhere:** Change `engine/recovery.py:181` from `new_consecutive > rec.max_consecutive_failures` to `new_consecutive >= rec.max_consecutive_failures` so `adaptive_recovery_node` and `evaluate_completion` agree on the exact failure bound (3 failures with default `max_consecutive_failures=3`).
  2. **Preserve `PARTIAL_SUCCESS` in `evaluate_completion.py:195`:** Compute `outcome = "PARTIAL_SUCCESS" if confirmed_findings else "FAILED"` instead of hardcoding `"FAILED"`.
  3. **Run duration & consecutive-failure guards universally (including `success_criteria`):** Move the wall-clock `max_duration_seconds` check and `consecutive_failures >= max_consecutive_failures` check **above** the `has_explicit_criteria` split (or include them in the `success_criteria` `audit_done` evaluation at line 449–483 so partial criteria satisfaction still maps accurately to `PARTIAL_SUCCESS` vs `FAILED`).
  4. **Make `recovery_pending` consistent and non-sticky:**
     - Only treat recovery as pending when `recovery.get("last_error")` is set AND `consecutive_failures < max_consecutive_failures` AND `iterations_used < max_iterations` AND `not stop_reason`.
     - Apply the same `recovery_pending` check before declaring `NO_FINDINGS`/`SUCCESS` in `autonomous_pentest` and `success_criteria` (when not budget-exhausted).
- **Acceptance Criteria:**
  - 3rd consecutive failure stops cleanly with `PARTIAL_SUCCESS` if confirmed findings exist, or `FAILED` otherwise.
  - `success_criteria` assessments respect `max_duration_seconds` and `max_consecutive_failures`.
  - No objective type can hang indefinitely in `recovery_pending`.

---

## 4. Phase 3 — Prompt Quality, Scope Awareness & Tool Calling (P1–P2)

> **Goal:** Give the planner accurate scope boundaries, readable execution history, and reliable structured tool invocation.

### LG-11: Fix Scope Filtering in `ToolSelector` & Enrich Planner Prompt Context
- **Files & Lines:**
  - `engine/planning/selector.py` (`ToolSelector.shortlist`, lines 50–96)
  - `engine/graph.py` (`plan_action_node`, lines 1124–1192)
  - `engine/prompts.py` (`format_planning_prompt`, lines 133–246)
  - `engine/context_manager.py` (`ContextPayload`, `ContextManager.build_payload`, lines 151–268)
- **Root Cause:**
  1. `ToolSelector.shortlist(state)` reads `state.get("scope")`, which does not exist in `AssessmentState`, disabling the `allowed_categories` hard filter.
  2. `format_planning_prompt` never tells the LLM what hosts, ports, categories, or `authorized_chain.allowed_steps` are permitted by scope.
  3. `format_planning_prompt` renders `action_history[-10:]` (opaque SHA-256 hex hashes) instead of a compact human-readable list of executed `(tool_name, target_host, target_port, key_args, status)` records.
- **Fix Design:**
  1. Update `ToolSelector.shortlist(state, limit=5, registry=None, scope=None)` to accept an explicit `scope: ScopeDocument | dict | None = None` parameter (falling back to `_get("scope")`), and pass `scope=self.scope` from `plan_action_node` (`engine/graph.py:1127` and line 1364 in failover).
  2. Add a compact `scope_summary: dict[str, Any]` to `ContextPayload` and `format_planning_prompt`:
     - `allowed_hosts`, `allowed_subnets`, `allowed_ports`, `allowed_categories`, `disallowed_categories`
     - `authorized_chain` (`enabled`, `max_steps`, `allowed_steps`) when enabled
  3. Replace the opaque fingerprint list in `### ACTION HISTORY & BLOCKED ATTEMPTS` (`engine/prompts.py:203`) with a compact summary of the last 10 `executed_actions`:
     ```json
     [{"action_id": "act-001", "tool": "nmap", "target": "lab:8080", "args": {...}, "status": "OK|FAILED", "error": "..."}]
     ```
     (Keep `action_history` hashes strictly for internal duplicate checking in `engine/graph.py`.)
  4. Include concise `blocked_actions` summaries (`tool`, `target`, `denied_reason`/`reject_reason`) so the LLM immediately sees why prior proposals were blocked and does not repeat them.
- **Acceptance Criteria:**
  - `ToolSelector.shortlist` never returns tools outside `self.scope.actions.allowed_categories`.
  - The planning prompt clearly displays allowed scope boundaries and human-readable executed/blocked actions.

---

### LG-12: Harden `BifrostClient` Validation Errors, Fallback Models & Tool Calling
- **Files & Lines:**
  - `integrations/bifrost/bifrost_client.py` (lines 179–492)
  - `core/config.py` (fallback model config)
- **Root Cause:**
  1. Primary-model Pydantic `ValidationError` on HTTP 200 is caught and discarded (`pass` at line 295), then misreported as `BifrostAPIError(200, "HTTP 200")` instead of `BifrostValidationError`.
  2. Hardcoded Groq fallback list (`lines 436–442`) includes invalid/typo model names (`"groq/gpt-04"`, `"groq/qwen/qwen3.8-27b"`, `"groq/gpt-4o"`).
  3. No schema-repair retry turn: when the model returns malformed JSON or violates `extra="forbid"`, Bifrost blindly retries the identical prompt on fallback models instead of feeding back the exact Pydantic validation error.
- **Fix Design:**
  1. Track `last_validation_error: ValidationError | None = None` in `complete_structured`. If all attempts fail and the failure was schema validation (HTTP 200), raise `BifrostValidationError(f"Schema validation failed for {schema.__name__}: {last_validation_error}")` instead of `BifrostAPIError(200, "HTTP 200")`.
  2. Add a single **targeted schema-repair retry** on validation failure (appending the assistant's invalid JSON + a short user message containing the concise Pydantic error details) before falling over to other models.
  3. Remove hardcoded typo model IDs from `bifrost_client.py:436–444`; drive fallback candidates purely from `self.fallback_model` and an optional configurable `BIFROST_EXTRA_FALLBACK_MODELS` list in `core/config.py`.
  4. *(Optional Enhancement — Native Tool Calling)*: Evaluate migrating `BifrostClient.complete_structured` to use OpenAI/Anthropic native `tools` + `tool_choice` (or `json_schema` strict structured outputs) with per-tool typed parameter schemas derived directly from each shortlisted adapter's `args_schema`. This eliminates untyped `arguments: dict[str, Any]` drift altogether.
- **Acceptance Criteria:** Invalid JSON/schema responses trigger one targeted repair attempt and raise `BifrostValidationError` with exact field errors if still invalid; zero calls are wasted on nonexistent hardcoded Groq model IDs.

---

## 5. Phase 4 — Budget Enforcement & Runtime Hygiene (P2)

### LG-13: Enforce `max_model_calls` & Accurate Retry Accounting
- **Files & Lines:**
  - `engine/graph.py` (`plan_action_node` lines 1084–1087, 1195–1286, 1488–1492)
  - `engine/nodes/evaluate_completion.py` (lines 175–191, 449–454)
- **Root Cause:** `ExecutionBudget.max_model_calls` (default 40) is never checked in `evaluate_completion.py`, and `plan_action_node` overwrites `budget["model_calls_used"]` with `len(telemetry_history)`, ignoring internal retries (compaction retries + 429/5xx retries).
- **Fix Design:**
  1. Count every actual LLM gateway attempt (initial call + compaction retries + transient retries) into `budget["model_calls_used"]` (or append a telemetry record per failed retry attempt so `len(telemetry_history)` remains the true single source of truth).
  2. Enforce `model_calls_used >= max_model_calls` in `evaluate_completion.py` alongside `iterations_used >= max_iterations` (for both legacy and `success_criteria` objectives), returning `PARTIAL_SUCCESS` if confirmed findings exist, else `FAILED` / `NO_FINDINGS`.
  3. Respect `cancel_check()` inside `plan_action_node`'s retry sleep loop (`engine/graph.py:1278`) and `adaptive_recovery_node`'s backoff sleep (`engine/graph.py:2593`) using short sleep increments so cancellation responds promptly instead of blocking for up to 30–90 seconds.
- **Acceptance Criteria:** Hitting `max_model_calls` terminates cleanly via `evaluate_completion`; cancellation interrupts backoff waits within <= 1 second.

---

## 6. Verification & Testing Plan

### Existing Test Suites to Run After Each Phase
Run targeted pytest suites via `uv run pytest`:
- **Unit tests:**
  - `tests/unit/test_failure_diagnosis.py` (LG-05, LG-06)
  - `tests/unit/test_tool_selector.py` (LG-08, LG-11)
  - `tests/unit/test_completion_criteria.py` (LG-10, LG-13)
  - `tests/unit/test_context_manager.py` & `tests/unit/test_context_loop_integration.py` (LG-02, LG-11)
  - `tests/unit/test_spec13_pipeline.py` (LG-01, LG-04, LG-10)
- **Integration tests:**
  - `tests/integration/test_tool_recovery.py` (LG-04, LG-06, LG-07, LG-08, LG-09)
  - `tests/integration/test_bifrost_client.py` (LG-02, LG-12)
  - `tests/integration/test_orchestrator.py` (LG-01, LG-03, LG-09)
- **Security tests:**
  - `tests/security/test_replanning_loop_guard.py` (LG-07, LG-08, LG-09)
  - `tests/security/test_scope_and_safety_hardening.py` (LG-09, LG-11)

### New Regression Tests to Add
1. **`test_recursion_limit_supports_full_max_iterations`**: Run orchestrator with `max_iterations=10` (requiring >55 LangGraph supersteps) and verify it completes cleanly without `GraphRecursionError`.
2. **`test_bifrost_gateway_sends_system_prompt`**: Mock `httpx.AsyncBaseTransport` and assert `messages[0]["role"] == "system"` contains `SYSTEM_PROMPT`.
3. **`test_heuristic_failover_produces_valid_decision`**: Force `model_gateway` to raise `BifrostAPIError(429, ...)` and assert `plan_action_node` produces a valid `AssessmentDecision` (with `rationale` and valid `nuclei` pinned `template` or alternate tool) without raising `ValidationError`.
4. **`test_failure_diagnosis_cleared_after_successful_tool`**: Fail action 1, succeed action 2, inspect the prompt passed to `model_gateway` on iteration 3, and assert `RECENT FAILURE & RECOVERY CONTEXT` is absent.
5. **`test_diagnose_localhost_127_not_tool_missing`**: Pass `"Connection refused to http://127.0.0.1:8080"` and `"Invalid arguments for http://127.0.0.1"` to `classify_action_failure` and assert they classify as `SERVICE_UNAVAILABLE` and `INVALID_ARGUMENTS` respectively.
6. **`test_target_down_fails_fast_not_retried`**: Pass `"could not resolve host"` / `"no route to host"` into `adaptive_recovery_node` and assert `can_continue == False` on the first failure.
7. **`test_transient_timeout_allows_bounded_retry_then_stops`**: Fail a tool with exit 124 twice, confirm retries execute fresh and increment `retry_counts_by_action["<tool>:<fp>"]`, then stop on the 3rd failure.
8. **`test_repeated_policy_denials_terminate_early`**: Have planner repeatedly propose an out-of-scope host and confirm the loop halts after 3 consecutive blocks rather than burning all 20 iterations.
9. **`test_success_criteria_enforces_duration_and_failure_bounds`**: Verify `evaluate_completion` with `success_criteria` halts when `max_duration_seconds`, `max_consecutive_failures`, or `max_model_calls` is exceeded.
10. **`test_tool_selector_enforces_scope_allowed_categories`**: Pass a `ScopeDocument` allowing only `network_recon` and verify `ToolSelector.shortlist` excludes `nuclei`, `zap`, and `ffuf`.
11. **`test_bifrost_validation_error_not_masked_as_200`**: Return HTTP 200 with malformed `AssessmentDecision` JSON and assert `BifrostValidationError` is raised (after repair retry), not `BifrostAPIError(200, "HTTP 200")`.

---

## 7. Rollout & Risk Checklist

- **Backward Compatibility:**
  - Keep `AssessmentState` TypedDict keys additive only (e.g., optional `last_failed_fingerprint` in `RecoveryState` with default `None`) so persisted SQLite checkpoints from prior runs deserialize cleanly.
  - Keep `ToolSelector.shortlist(state, limit=5)` signature backward-compatible by making `scope=None` optional.
  - Keep `create_bifrost_model_gateway(client)` backward-compatible by defaulting `system_prompt` to `SYSTEM_PROMPT`.
- **Execution Order:** Implement and test **Phase 1 → Phase 2 → Phase 3 → Phase 4** sequentially in separate commits/PRs so any behavioral shift in existing integration tests is isolated immediately.
