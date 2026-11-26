# ARGUS Cognitive Memory System — Design Document

**Status:** Draft for review  
**Date:** 2026-11-19  
**Scope:** Design only; no production behavior changes are proposed in this document.

---

## 1. Executive Summary

ARGUS already has several memory-like mechanisms: the `AssessmentState` object carries the current world model and history (`engine/state.py:79-148`), `ContextManager` builds a token-budgeted prompt slice (`engine/context_manager.py:186-353`), the Evidence Vault stores immutable raw artifacts, and SQLite checkpoints make the run resumable. What is missing is a **coherent, evidence-backed memory layer** that decides:

1. what the agent should remember across planning iterations,
2. how remembered items are indexed and retrieved,
3. how stale or contradictory items are superseded,
4. how memory is isolated between assessments, and
5. how memory influences planning without weakening the policy gate or the zero-hallucination guarantee.

This document proposes a layered memory system with four primary types:

| Memory type | Purpose | Current analogue | Proposed change |
|---|---|---|---|
| **Working** | What the planner sees right now | `ContextPayload` + rendered prompt (`engine/context_manager.py:151-180`, `engine/prompts.py:154-289`) | Make it retrieval-aware and explicitly budgeted by memory type |
| **Episodic** | What the agent tried, in what order, and with what outcome | `action_history`, `executed_actions`, `blocked_actions`, `recovery` (`engine/state.py:114-122`, `58-76`) | Promote to append-only, queryable records with structured failure/tool provenance |
| **Semantic** | What is true about the target/environment | `discovered_assets`, `discovered_services`, `observations`, `findings` (`engine/state.py:102-127`) | Extract typed entities/relations with confidence and evidence links |
| **Procedural** | How the agent should act | `ToolRegistry` manifests, `ToolSelector` scoring, `engine/recovery.py` taxonomy | Add versioned, deterministic playbooks and failure→fallback rules |

A fifth, **reflective/strategy memory**, is proposed as a *derived* layer: compact summaries of hypotheses, abandoned branches, and replan decisions. It is never authoritative on its own; every item must point back to episodic or semantic records.

**Core invariant:** memory may inform the planner and tool ranking, but it must never bypass `policy_gate`, alter scope, create evidence, or turn an unverified claim into a finding.

---

## 2. Goals and Non-Goals

### 2.1 Goals

- Reduce repeated failed actions across planning iterations.
- Preserve useful context when `ContextManager` compacts observations out of the prompt.
- Give the planner a durable “what have I tried and why did it fail?” view.
- Enable deterministic fallback suggestions grounded in failure class and tool capability.
- Keep every remembered fact traceable to evidence, observations, or action records.
- Make memory safe for pause/resume, crash recovery, and audit.
- Add no required external vector database or embedding service in v1.

### 2.2 Non-Goals

- No autonomous scope expansion.
- No model-generated evidence or findings.
- No cross-assessment learning by default.
- No generic shell/payload capability.
- No replacement for the Evidence Vault, SQLite checkpoints, or the Merkle ledger.
- No free-form “chat history” that grows without bound.

---

## 3. Current Architecture (Code-Grounded)

### 3.1 Execution loop

The production graph has **13 nodes** (`engine/graph.py:2953-2965`):

```
validate_scope → preflight → environment_discovery → connectivity_setup
→ recon → normalize_observations → plan_action → policy_gate → execute_tool
→ [adaptive_recovery | verify_finding] → evaluate_completion
→ [plan_action | report]
```

Conditional routing lives at `engine/graph.py:2915-2940`. The recursion budget is derived from `max_iterations` at `engine/graph.py:286-294`, so memory retrieval must be bounded per iteration and must not add unbounded loops.

The LLM is confined to proposing an `AssessmentDecision` (`packages/contracts/actions.py:156-177`) with decision types `EXECUTE_ACTION`, `RESEARCH_INTEL`, `OBJECTIVE_ACHIEVED`, `BLOCKED`, and `NEEDS_CLARIFICATION` (`actions.py:146-153`). Only `EXECUTE_ACTION` produces a tool proposal; all validation, policy checks, execution, and completion decisions remain deterministic. `NEEDS_CLARIFICATION` is currently not explicitly handled in `plan_action_node`; memory design should not rely on it.

There are two entry paths:

- `AssessmentOrchestrator.run()` at `engine/graph.py:2984-3034` initializes trace state, computes the recursion limit, and streams/invokes the graph.
- The production API worker constructs the orchestrator at `apps/api/runner.py:693-702` but **calls `orchestrator.graph.stream()` directly** at `runner.py:721-745`, bypassing `run()`. Memory initialization must therefore live in `AssessmentOrchestrator.__init__` (`engine/graph.py:192-216`) and in graph state defaults, not only in `run()`.

The planning node itself is `engine/graph.py:1144-1845`. Its critical memory-relevant sequence is:

1. increment iteration/model-call budget (`1147-1149`),
2. build a deterministic tool shortlist (`1187-1191`),
3. build and compact a `ContextPayload` (`1193-1233`),
4. render the prompt (`1253-1255`),
5. call `self.model_gateway(prompt)` (`1262-1263`),
6. handle 413/context-length retry (`1264-1304`) and transient/rate-limit retry (`1305-1366`),
7. validate the decision, deduplicate actions, and dispatch (`1635-1761`).

### 3.2 Existing memory-like surfaces

**Authoritative stores today** (memory must reference, not replace, these):

| Store | Role | Source |
|---|---|---|
| `AssessmentState` | Live graph state, checkpointed after each node | `engine/state.py:79-148`, `apps/api/runner.py:743-784` |
| Evidence Vault | Redacted raw tool outputs, SHA-256 digests, hash chain | `core/evidence/evidence_vault.py:41-119`, `204-274` |
| Merkle ledger | Append-only T1/T2/T3 records with inclusion proofs | `core/evidence/ledger.py:81-199`, `core/evidence/merkle_log.py` |
| SQLite | Assessments, events, findings, evidence metadata, checkpoints | `apps/api/database.py:21-140`, `647-677` |
| `ContextManager` / prompt builder | Working memory: bounded slices, summaries, compaction, token accounting | `engine/context_manager.py:151-353`, `engine/prompts.py:154-289` |
| Trace / event streams | Append-only JSONL trace and DB events | `core/evidence/trace_writer.py:58-181`, `apps/api/database.py:61-80` |

There is **no** existing vector store, embedding index, general memory service, learned retrieval, RL policy, or cross-assessment retrieval. The only explicit “memory” language is the `ContextManager` note that it avoids duplicate memory/storage systems (`engine/context_manager.py:1-7`).

| Surface | Location | Behavior | Gap |
|---|---|---|---|
| `AssessmentState` | `engine/state.py:79-148` | Holds topology, history, findings, recovery, budget, completion | Everything is one flat dict; no typed entities/relations or retrieval |
| `ContextPayload` | `engine/context_manager.py:151-180` | Windowed observations/research/findings plus summaries | Rebuilt each iteration; dropped items are summarized but not indexed for later recall |
| Prompt sections | `engine/prompts.py:192-287` | Renders topology, observations, research, findings, action history, recovery context | No explicit “relevant prior attempt” or “world model” retrieval |
| Duplicate prompt formatter | `engine/prompts.py:292-317` and `engine/context_manager.py:667-690` | Two `format_planning_prompt_from_payload(...)` implementations exist; `plan_action_node` uses `prompts.py` (`graph.py:1199`) | Memory sections must be added to the canonical formatter only, then the duplicate removed or delegated |
| `ToolSelector` | `engine/planning/selector.py:44-275` | Deterministic scoring by strategy, topology, objective, and failure penalty (`selector.py:240-246`) | Penalty is based on recent `executed_actions`; no durable tool/target/outcome memory |
| Capability index | `core/executor/tool_registry.py:111-150` | `find_by_capability()` / `capability_index()` / `available_tools()` exist | Only used in tests; the selector ranks on `tool.categories`, not capability IDs |
| `FailureType` / recovery | `engine/recovery.py:19-210` | Bounded backoff, retry counts, failure taxonomy | No per-branch “one fallback then abandon” memory; no recall of similar past incidents |
| Evidence Vault | `core/evidence/evidence_vault.py` | Content-addressed SHA-256 artifacts | Stores raw proof, not normalized facts with confidence/provenance |
| Compaction snapshot | `engine/context_manager.py:410-470`, `697-716`; `engine/state.py:148` | Vault artifact plus `context_summary`; stores metadata/summaries, not the full raw payload | Audit-friendly pattern to reuse, but no retrieval index |
| Checkpoints | `apps/api/database.py:647`, `apps/api/runner.py:335-389`, `apps/api/runner.py:735-765` | Full state JSON/blob after node transitions | Good for resume, poor for querying “what happened before?” |
| Exact-command evidence reuse | `core/evidence/evidence_vault.py:152-202`, `engine/graph.py:1970-1990` | Reuses successful artifacts only on byte-identical command match | Safe cache, not semantic recall |
| Environment/connectivity caches | `engine/nodes/env_discovery.py:29-36`, `engine/nodes/connectivity.py:53-62` | State-based resume shortcuts | Already solve narrow resume cases; do not reimplement |

### 3.3 Observed gaps that memory must not amplify

Two current inconsistencies are important prerequisites for memory work:

1. **Failure attribution.** The final dashboard classifier uses source hints and message text (`core/errors.py:215-382`). Typed tool timeouts can be flattened to `exit_code=124` before classification (`integrations/tools/base.py:216-217`, `engine/graph.py:2019-2023`). Memory must store the *structured* failure source/code, not just the string.
2. **Tool attribution.** Events currently derive `tool_name` from the proposed action (`apps/api/runner.py:1008-1012`, `1044-1112`), while `core/executor/tool_identity.py` exists to resolve the authoritative executed tool but is not wired in. An episodic record must use the executed tool identity, not the latest proposal.

If these are not fixed first, memory will faithfully remember incorrect labels and the planner will keep misdiagnosing.

A third boundary matters for retrieval design: `ContextPayload` deliberately does **not** carry `evidence_refs`; tests assert this at `tests/unit/test_context_manager.py:279-294` and `326-334`. Memory may carry evidence **IDs** for provenance, but must not become a second raw-artifact channel. The compaction snapshot is also metadata-only despite its docstring (`engine/context_manager.py:410-470`).

---

## 4. Memory Model

### 4.1 Working memory

**Owner:** `ContextManager`  
**Lifetime:** One `plan_action` invocation; persisted only through checkpoint/state.

Working memory remains the token-budgeted prompt payload. It gains a `memory_context` block with fixed sub-budgets:

```
ContextBudget.available_tokens
├── observations / research / findings  (existing)
├── episodic recall                     (new, default 15%)
├── semantic recall                     (new, default 20%)
├── procedural recall                   (new, default 10%)
└── reflection                          (new, default 5%)
```

The existing `compact()` logic (`engine/context_manager.py:278-353`) continues to control prompt size. When an item is dropped from the prompt, it is **not deleted**; it remains in episodic/semantic storage with a compact summary and a retrieval key.

Reuse the existing accounting rather than inventing a second budget:

- model limits and pattern fallback: `engine/context_manager.py:26-66`;
- `reserve_ratio = 0.25`, `compaction_threshold = 0.80`, 500-char field truncation: `engine/context_manager.py:44-46`;
- 4-chars-per-token heuristic: `engine/context_manager.py:73-79`;
- config bindings `CONTEXT_MAX_TOKENS`, `CONTEXT_RESERVE_RATIO`, `CONTEXT_COMPACTION_THRESHOLD`, `CONTEXT_MAX_RECENT_OBSERVATIONS`, `CONTEXT_MAX_RECENT_RESEARCH`: `core/config.py:234-264`.

The graph already records `context_tokens_estimated`, `context_compaction_count`, and `budget["context_payload_bytes"]` (`engine/graph.py:1235-1251`); memory retrieval must charge against that same budget.

### 4.2 Episodic memory

**Owner:** new `engine/memory/episodic.py`  
**Lifetime:** Per assessment; append-only; retained per policy.

An episode is one completed node-visible action outcome. It answers:

- What was proposed?
- What actually executed?
- Why did it succeed/fail?
- Which evidence and observations were produced?
- What recovery decision followed?
- Was the branch abandoned?

Example record:

```python
class EpisodeRecord(BaseModel):
    episode_id: str                    # ev-{assessment_id}-{seq}
    assessment_id: str
    scope_hash: str
    seq: int
    node: str                          # execute_tool, adaptive_recovery, verify_finding
    created_at: datetime

    action_id: str | None
    proposed_tool: str | None
    executed_tool: str | None          # authoritative, from execution identity
    tool_identity_mismatch: bool = False
    target_host: str | None
    target_port: int | None
    action_category: str | None
    redacted_arguments: dict[str, Any]

    outcome: str                       # SUCCESS | FAILURE | BLOCKED | SKIPPED
    exit_code: int | None
    failure_source: str | None         # gateway | planner | tool | target | policy
    failure_code: str | None           # FailureCode value
    diagnosis_class: str | None        # DP-03 classification
    branch_key: str | None             # tool + target + category fingerprint
    abandoned: bool = False

    duration_ms: int | None
    evidence_ids: list[str]
    observation_ids: list[str]
    finding_ids: list[str]
    recovery_action: str | None

    schema_version: int = 1
    content_hash: str                  # integrity check
```

**Rules:**

- Write once, keyed by `(assessment_id, seq)` or `(assessment_id, action_id, attempt)`.
- Idempotent upsert for crash/replay safety.
- Raw stdout/stderr stays in the Evidence Vault; episodes store references only.
- Arguments pass through the existing redactor before storage.

### 4.3 Semantic memory

**Owner:** new `engine/memory/semantic.py`  
**Lifetime:** Per assessment; mutable with provenance and supersession.

Semantic memory is the agent's structured world model. It is derived from normalized observations and verified findings, never from free-form model text.

```python
class EntityType(str, Enum):
    HOST = "host"
    SERVICE = "service"
    PORT = "port"
    ROUTE = "route"
    CAPABILITY = "capability"
    AUTH_WALL = "auth_wall"
    FINDING_CANDIDATE = "finding_candidate"


class SemanticEntity(BaseModel):
    entity_key: str                    # e.g. "service:192.168.100.5:8080:http"
    entity_type: EntityType
    attributes: dict[str, Any]
    confidence: float                  # 0.0-1.0
    proof_tier: str | None             # UNVERIFIED | VALIDATED | CONFIRMED
    evidence_ids: list[str]
    observation_ids: list[str]
    first_seen: datetime
    last_seen: datetime
    superseded_by: str | None = None
    schema_version: int = 1


class SemanticRelation(BaseModel):
    relation_id: str
    subject: str                       # entity_key
    predicate: str                     # runs, exposes, enables, requires_auth, pivots_to
    object: str                        # entity_key or literal
    confidence: float
    evidence_ids: list[str]
    created_at: datetime
```

**Confidence rules:**

| Source | Starting confidence |
|---|---:|
| Preflight capability probe | 1.0 |
| Recon observed service/version | 0.7 |
| Corroborated by second tool | +0.15 (cap 0.95) |
| Verified finding (Layer 3) | 1.0 |
| LLM-proposed memory candidate | 0.0 until evidence-backed |

Contradicting evidence does not overwrite in place. It creates a new entity version and sets `superseded_by` on the old one. This preserves auditability.

### 4.4 Procedural memory

**Owner:** `ToolRegistry` + new `engine/memory/procedural.py`  
**Lifetime:** Versioned configuration; may be global, but rules are evaluated against the active scope.

Procedural memory encodes “what tends to work”:

```python
class ProceduralRule(BaseModel):
    rule_id: str
    version: int
    trigger: dict[str, Any]            # failure_code, objective, capability, service
    recommendation: dict[str, Any]     # candidate tools, argument hints, branch action
    action: str                        # RETRY | FALLBACK | ABANDON_BRANCH | REQUEST_HUMAN
    policy_categories: list[str]       # must remain within scope
    evidence: list[str]                # episode_ids that support this rule
    confidence: float
    enabled: bool = True
```

Examples:

- `TOOL_TIMEOUT` + `network_recon` + scope timeout exhausted → try `http_probe` on discovered HTTP ports, then `ABANDON_BRANCH`.
- `TARGET_UNREACHABLE` → `ABANDON_BRANCH`; do not retry except after explicit operator resume.
- `POLICY_DENIED` → never auto-repair into an allowed action; report scope/policy failure.
- `INVALID_ARGUMENTS` → allow one schema repair, then fallback.

**Guardrail:** a procedural rule may only recommend tools/categories already present in the active `ToolRegistry` and allowed by `ScopeDocument`. The policy gate remains the final authority.

### 4.5 Reflective / strategy memory

**Owner:** new `engine/memory/reflection.py`  
**Lifetime:** Per assessment; compact, bounded, derived.

```python
class ReflectionRecord(BaseModel):
    reflection_id: str
    assessment_id: str
    iteration: int
    hypothesis: str
    supporting_episode_ids: list[str]
    abandoned_branches: list[str]
    strategy_change: str | None
    model_call_id: str | None
    created_at: datetime
    confidence: float
```

Reflection is produced by a deterministic consolidator after `verify_finding` or `adaptive_recovery`. The LLM may emit a structured `memory_candidate`, but it is validated against episode IDs and evidence references before being stored. Free-form model prose is never trusted as memory.

---

## 5. Proposed Architecture

### 5.1 Component view

```mermaid
flowchart TD
    subgraph Graph["LangGraph nodes"]
        RECON["recon / normalize_observations"]
        PLAN["plan_action"]
        EXEC["execute_tool"]
        REC["adaptive_recovery"]
        VER["verify_finding"]
        COMP["evaluate_completion"]
    end

    subgraph Memory["Cognitive Memory Layer"]
        BROKER["MemoryBroker\n(write/read API, idempotent)"]
        EPI["EpisodicStore"]
        SEM["SemanticStore"]
        PROC["ProceduralStore"]
        REF["ReflectionStore"]
        RET["MemoryRetriever\n(bounded, deterministic ranking)"]
        CON["MemoryConsolidator\n(extract, dedupe, supersede)"]
    end

    subgraph Storage["Storage & Proof"]
        DB[("SQLite memory tables\nWAL, scoped by assessment")]
        VAULT["EvidenceVault\n(raw artifacts, SHA-256)"]
        CKPT["Graph checkpoints\n(resume cursor)"]
    end

    RECON -->|normalized observations| CON
    EXEC -->|action result + identity| BROKER
    REC -->|failure classification| BROKER
    VER -->|verified finding| CON
    BROKER --> EPI
    BROKER --> REF
    CON --> SEM
    CON --> PROC
    EPI --> DB
    SEM --> DB
    PROC --> DB
    REF --> DB
    PLAN -->|retrieve| RET
    RET --> EPI
    RET --> SEM
    RET --> PROC
    RET --> REF
    RET -->|memory_context| PLAN
    VAULT -.->|evidence refs only| DB
    CKPT -.->|memory_cursor| DB
```

### 5.2 Storage

Use SQLite in the existing deployment rather than introducing a new service. Tables:

```sql
CREATE TABLE memory_episodes (
    episode_id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    seq INTEGER NOT NULL,
    node TEXT NOT NULL,
    payload_json TEXT NOT NULL,
    content_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    UNIQUE(assessment_id, seq)
);

CREATE TABLE memory_entities (
    entity_key TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    entity_type TEXT NOT NULL,
    confidence REAL NOT NULL,
    proof_tier TEXT,
    payload_json TEXT NOT NULL,
    first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL,
    superseded_by TEXT
);

CREATE TABLE memory_relations (
    relation_id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    scope_hash TEXT NOT NULL,
    subject TEXT NOT NULL,
    predicate TEXT NOT NULL,
    object TEXT NOT NULL,
    payload_json TEXT NOT NULL
);

CREATE TABLE memory_rules (
    rule_id TEXT NOT NULL,
    version INTEGER NOT NULL,
    scope_hash TEXT,             -- NULL means global
    payload_json TEXT NOT NULL,
    enabled INTEGER NOT NULL,
    PRIMARY KEY(rule_id, version)
);

CREATE TABLE memory_reflections (
    reflection_id TEXT PRIMARY KEY,
    assessment_id TEXT NOT NULL,
    iteration INTEGER NOT NULL,
    payload_json TEXT NOT NULL,
    created_at TEXT NOT NULL
);

CREATE INDEX idx_memory_scope ON memory_episodes(assessment_id, scope_hash);
CREATE INDEX idx_memory_entity_type ON memory_entities(assessment_id, entity_type);
```

**Evidence boundary:** the memory database stores references (`evidence_id`, `observation_id`, `action_id`) but never raw tool output. The Evidence Vault remains the only source of raw proof.

**Checkpoint boundary:** add a small `memory_cursor` to `AssessmentState` so resume knows the last committed episode sequence. Full memory content is not duplicated into checkpoints.

**Ordering caveat:** `Database.get_latest_checkpoint()` orders only by `created_at DESC` (`apps/api/database.py:664-677`). If memory writes are tied to checkpoints, store an explicit checkpoint ID and episode sequence in the memory row; do not infer order from timestamps. Resume logic in both the router (`apps/api/routers/assessments.py:785-961`) and runner (`apps/api/runner.py:335-388`) must produce the same prompt semantics with memory enabled.

### 5.3 MemoryService seam

Introduce a narrow interface rather than scattering store calls through the graph:

```python
class MemoryService(Protocol):
    def record_episode(self, episode: EpisodeRecord) -> None: ...
    def upsert_fact(self, entity: SemanticEntity) -> None: ...
    def record_procedure(self, rule: ProceduralRule) -> None: ...
    def retrieve(
        self,
        query_context: dict[str, Any],
        budget: dict[str, int],
        filters: dict[str, Any],
    ) -> MemoryContext: ...
```

Inject it into `AssessmentOrchestrator.__init__` alongside `evidence_vault`, `tracer`, and `context_budget` (`engine/graph.py:192-216`). `ContextManager` is the only component allowed to turn `MemoryContext` into prompt text.

### 5.4 Write path

1. A node produces a deterministic result (action outcome, diagnosis, verified finding).
2. `MemoryBroker.append_*()` validates the record against a Pydantic schema.
3. Redaction runs on any free-text/argument field.
4. The record is hashed and upserted idempotently.
5. A best-effort SSE event (`memory_written`) is emitted with ID and type only, never raw secrets.
6. This event is logged in the tracer with `assessment_id`, `memory_id`, and source node.

**No writes from `plan_action` directly.** The planner proposes actions; it does not mutate memory stores.

### 5.5 Read path

Before `plan_action` builds its prompt:

1. `MemoryRetriever.retrieve(state, memory_cursor, objective, budget)` runs.
2. Candidates are filtered by:
   - `assessment_id` and `scope_hash`,
   - active target/host/port/service,
   - current objective and strategy,
   - recency window,
   - confidence/proof tier.
3. Candidates are scored deterministically:

```
score =
    3 * objective_match
  + 2 * target_match
  + 1 * recency_decay
  + 2 * proof_tier_weight
  + 1 * novelty_bonus
  - 4 * superseded_or_contradicted
  - 3 * low_confidence
```

4. Top-N per type is selected under the memory sub-budgets.
5. `ContextManager.build_payload()` receives the slice as `memory_context`.
6. `format_planning_prompt()` renders it in explicit sections with provenance IDs.

No embeddings in v1. Retrieval is structured filtering plus deterministic scoring. If embeddings are added later, they are an **optional recall mechanism**; all returned IDs are still resolved through the structured stores and verified before prompt injection.

### 5.6 Consolidation and forgetting

- **Deduplication:** observations and episodes are hashed; identical normalized content is linked, not duplicated.
- **Supersession:** new evidence creates a new semantic entity version; old version is marked superseded.
- **Decay:** episodic recall weight decreases with iteration distance, but the record is retained.
- **Forgetting:** retention is configurable per assessment; deletion removes derived memory rows only. Evidence Vault and ledger content are never deleted by memory retention.
- **Compaction bridge:** when `ContextManager.compact()` drops observations from the prompt, it emits a summary that includes memory IDs. Future retrieval can expand those IDs back into bounded context.

---

## 6. Graph Integration

### 6.1 Node-by-node changes

| Node | Memory interaction |
|---|---|
| `validate_scope` | Compute/store `scope_hash` used to partition all memory rows |
| `preflight` | Write capability entities with confidence 1.0 |
| `environment_discovery` / `connectivity_setup` | Write route/environment entities |
| `recon` | Write episodes for each baseline tool run; semantic extractor consumes normalized observations |
| `normalize_observations` | Run semantic consolidation: host/service/port entities and relations |
| `plan_action` | Retrieve memory context; log retrieved IDs in planner trace; no direct writes |
| `policy_gate` | Optionally write `BLOCKED` episode with policy failure code; never reads memory for authorization |
| `execute_tool` | Write authoritative episode with executed tool identity, failure source/code, evidence IDs |
| `adaptive_recovery` | Write diagnosis/recovery decision; update branch abandonment state; update procedural rule evidence |
| `verify_finding` | Write verified finding IDs; raise semantic entity confidence/proof tier |
| `evaluate_completion` | Read memory cursor to ensure all terminal outcomes have a final reflection |
| `report` | Optionally embed a bounded “assessment memory summary” appendix with IDs and hashes |

Additional integration notes:

- `RESEARCH_INTEL` decisions update `research_refs`, `latest_research`, and `research_history` and set `current_strategy = "CVE_VERIFICATION"` (`engine/graph.py:1763-1835`). Research should become an episodic event with source markers; it is context, never proof (`engine/prompts.py:225`).
- The planner already blocks duplicate/non-transient repeated proposals at `engine/graph.py:1678-1748`. Memory must feed this guard with structured episode IDs rather than reimplementing it.
- `MemoryBroker` should be injected alongside `policy_engine`, `evidence_vault`, `tool_registry`, `tracer`, and `checkpoint_saver` in `AssessmentOrchestrator.__init__` (`engine/graph.py:192-216`) so both `run()` and the API worker get the same instance.
- `execute_tool` success resets recovery counters (`engine/graph.py:2118-2127`). Episodic memory should record the reset as a recovered outcome, not erase history.

### 6.2 State additions

Add optional fields with safe defaults so existing checkpoints remain valid:

```python
class AssessmentState(TypedDict):
    ...
    memory_enabled: bool                    # default False
    memory_cursor: dict[str, Any]           # {"last_episode_seq": 0}
    memory_context: dict[str, Any]          # retrieved slice for current planning step
    memory_summary_ref: str | None          # evidence_id of compaction bridge summary
```

`memory_context` is derived and should not be treated as source of truth. Source of truth remains the memory database plus Evidence Vault references.

### 6.3 Prompt changes

Extend `format_planning_prompt()` (`engine/prompts.py:154-289`) with sections:

```
### RELEVANT PRIOR ATTEMPTS (Episodic Memory, Not Proof)
### CURRENT WORLD MODEL (Semantic Memory)
### APPLICABLE PLAYBOOKS (Procedural Memory)
### STRATEGY REFLECTION (Derived, Not Evidence)
```

Each section must include:

- memory IDs,
- source node / evidence IDs where applicable,
- explicit warning: “Context only; do not treat as evidence or authorization.”

The existing recovery section (`engine/prompts.py:248-271`) becomes a special case of episodic recall rather than a separate ad-hoc block.

Because a duplicate `format_planning_prompt_from_payload()` exists in `engine/context_manager.py:667-690`, phase 0 should first make `prompts.py` the single canonical implementation and have the context-manager version delegate to it. Otherwise memory sections can silently diverge between call sites.

### 6.4 Tool selection changes

`ToolSelector.shortlist()` (`engine/planning/selector.py:50-275`) gains a `memory_context` input:

- Add score bonus for tools with successful episodes on the same target/service/category.
- Increase the existing failure penalty at `selector.py:240-246` when the same `(tool, target, argument fingerprint)` has repeated failures.
- Apply procedural rule recommendations only if the tool is registered and in an allowed category; preserve the existing hard gates at `selector.py:89-98` and `168-176`.
- Prefer capability IDs from `ToolRegistry.capability_index()` (`core/executor/tool_registry.py:122-131`) when a procedural rule names a capability; today the selector ranks mostly on `tool.categories`.
- Emit `score_components["memory"]` so every ranking remains explainable and deterministic sorting at `selector.py:268-275` is preserved.

### 6.5 Recovery changes

`engine/recovery.py` gains branch-level timeout policy using episodic memory:

```
first timeout on branch  → diagnose environment, record episode, allow one fallback
fallback fails           → mark branch abandoned, preserve observations, continue independent work
third timeout on branch  → ignore branch in selector until explicit operator resume
```

This complements the existing global `consecutive_failures` and `retry_counts_by_action` bounds (`engine/recovery.py:171-210`) rather than replacing them.

### 6.6 Event feed changes

Emit two new SSE events:

- `memory_written`: `memory_id`, `memory_type`, `source_node`, `episode_seq`
- `memory_retrieved`: counts by type, top IDs, token cost

Add both names to `ASSESSMENT_EVENT_NAMES` (`apps/web/src/lib/assessmentEvents.ts:12-60`). The dashboard can show a compact “agent recall” panel, but must not let operators edit memory directly in v1.

---

## 7. Safety, Security, and Integrity

### 7.1 Invariants

1. **Policy supremacy:** memory never grants scope; only `ScopeDocument` and `policy_gate` do.
2. **Evidence supremacy:** memory never creates findings; only the verification pipeline does.
3. **Prompt injection containment:** tool output and web research are data, never instructions. Memory records are schema-validated before rendering.
4. **Scope isolation:** all rows are keyed by `assessment_id` + `scope_hash`. Cross-assessment reads require explicit opt-in and equivalent scope.
5. **Redaction:** secrets, tokens, authorization headers, and credentials are redacted before write (`core/evidence/evidence_vault.py` redaction path).
6. **Auditability:** every retrieved memory ID is logged to the tracer and SSE feed.
7. **Integrity:** each record has a content hash; append-only tables are covered by the assessment proof bundle.
8. **No confidence promotion:** memory never advances a finding tier; `FindingVerifier` remains the authority (`core/findings/finding_verifier.py:22-231`).
9. **Simulation/live isolation:** simulated episodes are tagged and excluded from live proof, foothold, and cross-assessment reasoning (`engine/graph.py:245-253`).
10. **No duplicate authorities:** do not replace the Evidence Vault, ledger/proof system, policy gate, duplicate-action guard, tool catalog, or environment caches. Memory is advisory, attributed, bounded and reference-based.

### 7.2 Threat model

| Threat | Mitigation |
|---|---|
| Poisoned tool output inserts fake memory | Only deterministic extractors write semantic facts; LLM candidates need evidence refs |
| Cross-scope data leakage | `scope_hash` partition + explicit opt-in for cross-assessment memory |
| Stale service data causes wrong action | Confidence decay, `superseded_by`, provenance display |
| Prompt injection in memory text | Sanitize, wrap in delimiters, label as untrusted context |
| Memory grows without bound | Per-type recall budgets, retention policy, append-only indexes |
| Replay duplicates episodes | Idempotent upsert by `(assessment_id, seq/action_id)` |
| Unauthorized tool recommendation | Procedural rules constrained to `ToolRegistry` and allowed categories |
| Secret written to memory | Pre-write redaction and schema allowlist |
| Simulation data contaminates live run | Simulation tag on every episode; live retrieval filters it out |
| Cross-assessment foothold reuse | Preserve existing rejection (`tests/security/test_stage2_verification.py:180-222`); memory never reuses another run's proof |
| Prompt diverges after resume | Deterministic retrieval, explicit `memory_cursor`, same router/runner semantics |
| Memory write tied to unordered checkpoint | Store explicit checkpoint ID + sequence; do not rely on `created_at` ordering |

### 7.3 Human override

Operators must be able to:

- disable memory per assessment,
- view memory records with provenance,
- clear derived memory for an assessment (not the Evidence Vault),
- resume with memory context suppressed.

---

## 8. Evaluation Plan

### 8.1 Metrics

| Metric | Definition | Target |
|---|---|---|
| Repeated failed action rate | Same `(tool, target, fingerprint)` attempted again after failure | Reduce ≥ 30% |
| Context compaction frequency | `context_compaction_count` per run | No increase |
| Prompt token cost | `budget.context_tokens_estimated` | ≤ +10% at equal progress |
| Time to first verified finding | Wall clock from `assessment_started` | Reduce ≥ 20% |
| Finding precision | Confirmed findings / reported findings | No regression |
| Recovery success rate | Failures followed by productive action vs. abandoned branch | Increase |
| Zero-host correctness | Clean zero-host scan reports success, not partial/failed | 100% |
| Memory provenance coverage | Retrieved items with valid evidence/action refs | 100% |

### 8.2 Test strategy

- **Unit:** schema validation, redaction, idempotent upsert, scope filtering, retrieval ranking, supersession.
- **Integration:** graph node writes memory, resume from checkpoint with `memory_cursor`, prompt rendering with memory sections, SSE events.
- **Security:** prompt injection via tool output, cross-scope read attempt, policy deny not converted to fallback, secret redaction, scope-hash isolation, live/simulation isolation, no raw-evidence duplication, no finding-tier promotion from memory.
- **Regression:** tool timeout classified as `TOOL_TIMEOUT`, executed tool identity wins over proposed tool, zero-host vs partial vs failed completion, deterministic resume with memory enabled.
- **Benchmark:** existing six-target matrix (`clean-nginx`, `lab-apache`, `juice-shop`, `auth-wall`, `multistep`, `negative-control`) with memory on/off. No lab-specific facts are stored in global memory.

### 8.3 Experiments

1. **Shadow mode:** write memory, do not retrieve. Validate correctness and overhead.
2. **Recall-only:** retrieve episodic memory, keep selector unchanged.
3. **Full v1:** episodic + semantic + static procedural rules.
4. **Optional phase 2:** reflective memory and opt-in cross-assessment recall.

---

## 9. Rollout Plan

| Phase | Scope | Exit criteria |
|---|---|---|
| 0 — Instrument | `MemoryService` seam, memory tables, episodes only; consolidate duplicate prompt formatter; no planner behavior change | Idempotent writes, single canonical formatter, no event/state regressions |
| 1 — Recall | Episodic recall in prompt | Repeated-action rate drops; token cost within budget |
| 2 — World model | Semantic extraction, provenance, supersession | 100% provenance coverage; no unverified facts become findings |
| 3 — Playbooks | Static procedural rules, memory-aware selector | All recommendations policy-valid; no scope escapes |
| 4 — Reflection | Derived strategy notes, optional cross-assessment | Opt-in only; full audit trail |

### Feature flags

```text
ARGUS_ENABLE_COGNITIVE_MEMORY=false
ARGUS_MEMORY_DB_PATH=./memory.db
ARGUS_MEMORY_EPISODIC_RECALL=8
ARGUS_MEMORY_SEMANTIC_RECALL=12
ARGUS_MEMORY_PROCEDURAL_RECALL=3
ARGUS_MEMORY_REFLECTION_RECALL=2
ARGUS_MEMORY_RETENTION_DAYS=30
ARGUS_MEMORY_CROSS_ASSESSMENT=false
ARGUS_MEMORY_MAX_PROMPT_TOKENS=6000
```

All flags default to conservative values. Existing assessments remain unchanged when the feature is off.

---

## 10. Open Questions

1. **Storage topology:** separate `memory.db` (recommended for isolation) or tables in `argus.db`?
2. **Cross-assessment learning:** should successful playbooks ever become global? Recommendation: no in v1; only opt-in with equivalent `scope_hash`.
3. **Reflection author:** deterministic consolidator vs. LLM candidate? Recommendation: deterministic consolidator only; LLM may nominate, never store directly.
4. **Embeddings:** required or optional? Recommendation: optional recall accelerator only, never an authority.
5. **Retention:** what is the right default for episodic records in regulated deployments?
6. **Operator editing:** should memory be editable? Recommendation: no in v1; provide clear/delete, not rewrite.
7. **Tenant/project dimension:** current code keys by `assessment_id` + `scope_hash` only. Is an explicit tenant/project ID required before any cross-assessment recall? Recommendation: add it before enabling phase 4.

---

## 11. Worked Example

1. `recon` runs `nmap` against `192.168.100.5`; the process times out after the central timeout clamp.
2. `execute_tool` writes an episode:
   - `executed_tool = "nmap"`, `proposed_tool = "http_probe"` if a stale proposal exists,
   - `failure_source = "tool"`, `failure_code = "TOOL_TIMEOUT"`,
   - `evidence_ids = [ev-...]`.
3. `adaptive_recovery` diagnoses the environment from state/capabilities/routes, writes a reflection, and records a fallback branch key.
4. `plan_action` retrieves:
   - the timeout episode,
   - the capability entity showing `http_probe` available,
   - a procedural rule for HTTP service probing after tool timeout.
5. The prompt says: “Prior nmap attempt timed out; `http_probe` is available and has a successful prior episode on port 8080. This is context only; verify with evidence.” The planner proposes `http_probe`.
6. `policy_gate` still independently validates target, port, category, and arguments. Memory does not approve anything.
7. If `http_probe` also fails, the branch is marked abandoned; partial observations remain in semantic memory, and the planner continues with independent authorized tasks.
8. `evaluate_completion` reports partial success with preserved evidence, not a generic failure.

---

## 12. Appendix: Key Source References

| Topic | File / lines |
|---|---|
| State schema | `engine/state.py:14-148` |
| Graph nodes and routing | `engine/graph.py:286-294`, `2915-2965` |
| Context payload and compaction | `engine/context_manager.py:151-180`, `209-353` |
| Planning prompt | `engine/prompts.py:154-289` |
| Deterministic tool selection | `engine/planning/selector.py:15-275` |
| Tool registry/security gates | `core/executor/tool_registry.py:20-120` |
| Recovery taxonomy/backoff | `engine/recovery.py:19-210` |
| Failure codes and guidance | `core/errors.py` |
| Execution tool identity helper | `core/executor/tool_identity.py` |
| Event contract | `apps/web/src/lib/assessmentEvents.ts:12-60` |
| Checkpoint persistence | `apps/api/database.py:647`, `apps/api/runner.py:735-745` |
| Planner node and retries | `engine/graph.py:1144-1845` |
| Decision contracts | `packages/contracts/actions.py:82-177` |
| Capability index | `core/executor/tool_registry.py:111-150` |
| Evidence/ledger/proof system | `core/evidence/evidence_vault.py`, `core/evidence/ledger.py`, `core/evidence/merkle_log.py`, `core/evidence/proof_capsule.py` |
| Finding confidence authority | `core/findings/finding_verifier.py:22-231` |
| Checkpoint ordering caveat | `apps/api/database.py:664-677` |
| Context config bindings | `core/config.py:234-264` |
| Architecture context | `docs/SYSTEM_ARCHITECTURE.md`, `docs/LANGGRAPH_LOOP_DEEP_DIVE.md` |
