# LangGraph Assessment Loop — Exhaustive Engine Deep Dive

> **Engine Specification:** *The Deterministic, State-Governed Autonomous Penetration Testing Loop of ARGUS.*  
> **Source Reference:** [`argus/engine/graph.py`](file:///Users/ajaysingh/Documents/Open-source/argus/engine/graph.py)

---

## 1. Architectural Motivation: Why LangGraph?

Traditional autonomous security agent frameworks (e.g. AutoGen, CrewAI, multi-agent chat swarms) suffer from severe flaws when applied to offensive cybersecurity and penetration testing:

1. **Unbounded Cognitive Divergence:** Multi-agent swarms frequently get trapped in infinite debate loops, debating tool selection or hallucinations without executing verifiable steps.
2. **Unchecked Tool Execution Privileges:** Granting an LLM direct execution access (such as open bash tool calling) easily leads to out-of-scope subnet scanning, denial of service, or severe safety violations.
3. **Loss of Cryptographic Custody:** Free-form conversational agents mutate unstructured chat histories, losing the content-addressable link between a discovered vulnerability and its underlying raw packet capture or tool response.

ARGUS eliminates these risks by organizing the entire penetration test around a **single, stateful, deterministic 13-node directed graph** implemented using **LangGraph** (`langgraph>=1.0.0`):

- **The Graph is the Single Source of Truth:** All knowledge—discovered assets, open ports, software banners, cryptographic SHA-256 evidence IDs, verified findings, token usage, and recovery state—resides in a strictly typed `AssessmentState` dictionary.
- **Deterministic Governance Isolates the LLM:** The LLM is confined strictly to Node 7 (`plan_action`). It has **zero direct access to tool execution**. Every proposed action must pass through deterministic policy gates (`policy_gate`) before any process is executed.
- **Formal Termination Guarantees:** Strict execution budgets (maximum iterations, model calls, duration seconds), adaptive failure circuit breakers, and objective completion criteria guarantee that the graph always converges to a terminal state (`report`).

---

## 2. The Core State Schema (`AssessmentState`)

All data circulating through the LangGraph engine is stored in `AssessmentState`, defined in [`argus/engine/state.py`](file:///Users/ajaysingh/Documents/Open-source/argus/engine/state.py) as a Python `TypedDict`. Every node in the graph accepts this dictionary and returns a partial state delta that LangGraph merges into the root state.

```mermaid
classDiagram
    class AssessmentState {
        +str assessment_id
        +dict target
        +dict assessment_objective
        +str scope_id
        +str scope_version
        +str scope_snapshot_hash
        +str status
        +str execution_mode
        +bool simulation_mode
        +list~dict~ available_tools
        +list~dict~ capabilities
        +list~str~ discovered_assets
        +list~str~ unauthorized_discovered_assets
        +list~dict~ discovered_services
        +list~dict~ observations
        +list~dict~ research_refs
        +list~dict~ footholds
        +str current_strategy
        +dict current_action
        +str resolved_ip
        +list~str~ action_history
        +list~dict~ executed_actions
        +list~dict~ blocked_actions
        +list~dict~ evidence_refs
        +list~dict~ findings
        +list~dict~ rejected_findings
        +dict budget
        +dict cancellation
        +dict recovery
        +dict completion
        +dict failure_diagnosis
        +dict environment_discovery
        +dict connectivity_setup
        +int replan_count
    }

    class ExecutionBudget {
        +int max_duration_seconds
        +int max_iterations
        +int max_model_calls
        +int iterations_used
        +int model_calls_used
        +int total_tokens_used
    }

    class RecoveryState {
        +int consecutive_failures
        +int max_consecutive_failures
        +float active_backoff_seconds
        +str last_failure_type
        +str last_error
        +str last_failed_tool
        +str last_failed_action_id
        +dict retry_counts_by_action
    }

    class CompletionEvaluation {
        +bool is_completed
        +str outcome
        +list~str~ satisfied_goals
        +list~str~ verification_evidence_ids
        +list~dict~ criteria_results
        +list~str~ unmet_criteria
        +str summary
    }

    class CancellationState {
        +bool is_cancelled
        +datetime cancelled_at
        +str cancelled_by
        +str reason
    }

    AssessmentState *-- ExecutionBudget
    AssessmentState *-- RecoveryState
    AssessmentState *-- CompletionEvaluation
    AssessmentState *-- CancellationState
```

### State Sub-Models:
- **`ExecutionBudget`:** Enforces hard resource ceilings (`max_iterations`, `max_model_calls`, `max_duration_seconds`).
- **`RecoveryState`:** Tracks consecutive tool failures, exponential backoff timing, and failure classification so the system can heal or safely stop.
- **`CompletionEvaluation`:** The authoritative verdict on whether the objective was met (`is_completed=True/False`, `outcome="SUCCESS" | "PARTIAL_SUCCESS" | "FAILED" | "CANCELLED"`).
- **`CancellationState`:** Tracks asynchronous stop signals emitted by the user or API.
- **`EnvironmentTopology`:** Stores discovered Docker containers, networks, port aliases, and dynamically attached interface routes.

---

## 3. The 13-Node LangGraph Assessment Topology

The workflow graph comprises **13 discrete nodes** and **6 conditional routing edges**:

```mermaid
flowchart TD
    START([START]) --> validate_scope[1. validate_scope]
    
    validate_scope -->|_should_continue_from_scope\n[FAILED]| report[13. report]
    validate_scope -->|_should_continue_from_scope\n[RUNNING]| preflight[2. preflight]
    
    preflight -->|_should_continue_from_preflight\n[FAILED]| report
    preflight -->|_should_continue_from_preflight\n[READY]| environment_discovery[3. environment_discovery]
    
    environment_discovery -->|Fixed Edge| connectivity_setup[4. connectivity_setup]
    connectivity_setup -->|Fixed Edge| recon[5. recon]
    recon -->|Fixed Edge| normalize_observations[6. normalize_observations]
    normalize_observations -->|Fixed Edge| plan_action[7. plan_action]
    
    %% Planning Decisions
    plan_action -->|_should_continue_from_plan\n[is_completed == True]| report
    plan_action -->|_should_continue_from_plan\n[current_action proposed]| policy_gate[8. policy_gate]
    plan_action -->|_should_continue_from_plan\n[no action / stop]| evaluate_completion[12. evaluate_completion]
    
    %% Policy Decisions
    policy_gate -->|_should_continue_from_policy\n[action approved]| execute_tool[9. execute_tool]
    policy_gate -->|_should_continue_from_policy\n[action blocked]| evaluate_completion
    
    %% Tool Execution Results
    execute_tool -->|_should_continue_from_execute\n[tool failed / error]| adaptive_recovery[10. adaptive_recovery]
    execute_tool -->|_should_continue_from_execute\n[tool succeeded]| verify_finding[11. verify_finding]
    
    adaptive_recovery -->|Fixed Edge| evaluate_completion
    verify_finding -->|Fixed Edge| evaluate_completion
    
    %% Loop Evaluation
    evaluate_completion -->|_should_continue_from_completion\n[is_completed == True]| report
    evaluate_completion -->|_should_continue_from_completion\n[is_completed == False]| plan_action
    
    report -->|Fixed Edge| END([END])

    classDef loopFill fill:#1e293b,stroke:#38bdf8,stroke-width:2px;
    class plan_action,policy_gate,execute_tool,adaptive_recovery,verify_finding,evaluate_completion loopFill;
```

---

## 4. Phase-by-Phase Node Mechanics & State Mutations

### Phase 1: Authorization, Preflight & Universal Connectivity

#### Node 1: `validate_scope`
- **Purpose:** Verifies that the active `ScopeDocument` is cryptographically and temporally valid before any network socket is opened.
- **Inputs:** `state["scope_snapshot_hash"]`, `self.scope`.
- **Logic:**
  ```python
  is_valid, reason = ScopeValidator.validate_scope_document(self.scope)
  if not is_valid:
      return {
          "status": "FAILED",
          "stop_reason": f"Scope validation failed: {reason}",
          "completion": CompletionEvaluation(is_completed=True, outcome="FAILED", summary=reason).model_dump()
      }
  return {"status": "RUNNING"}
  ```
- **Conditional Branch (`_should_continue_from_scope`):**
  - If `status == "FAILED"` $\rightarrow$ **`report`** (Halts immediately).
  - Else $\rightarrow$ **`preflight`**.

---

#### Node 2: `preflight`
- **Purpose:** Verifies environment capabilities and tool readiness (e.g. checking whether `nmap`, `nuclei`, or `zap` binaries exist in `$PATH` or Docker container).
- **Inputs:** `state["available_tools"]`.
- **Logic:** Calls `engine.nodes.preflight.run_preflight_node`. Populates `state["capabilities"]` with readiness probes (`READY`, `DEGRADED`, `UNAVAILABLE`).
- **Conditional Branch (`_should_continue_from_preflight`):**
  - If required base capabilities are missing $\rightarrow$ **`report`**.
  - Else $\rightarrow$ **`environment_discovery`**.

---

#### Node 3: `environment_discovery` (LE-08)
- **Purpose:** Discovers the target execution environment (Docker containers, networks, internal IP addresses, port mappings, and host aliases).
- **Logic:**
  1. Detects available adapters (Docker Adapter via Socket Proxy, Host Adapter, Isolated Lab Adapter).
  2. Queries the Docker Engine API via the HAProxy boundary proxy (`GET /v1.*/containers/json`, `GET /v1.*/networks`).
  3. Maps target hostnames to concrete internal endpoints.
- **Outputs Mutated:** `state["environment_discovery"]` containing discovered containers, networks, and aliases.
- **Transition:** Fixed edge $\rightarrow$ **`connectivity_setup`**.

---

#### Node 4: `connectivity_setup` (LE-08)
- **Purpose:** Establishes necessary authorized network connectivity before reconnaissance begins.
- **Logic:**
  1. Determines required lab networks for authorized targets.
  2. Issues dynamic attachment requests (`POST /v1.*/networks/{id}/connect`) through the HAProxy boundary proxy.
  3. Verifies socket liveness and sets `state["resolved_ip"]`.
- **Outputs Mutated:** `state["connectivity_setup"]` containing attached network IDs and resolved target routes.
- **Transition:** Fixed edge $\rightarrow$ **`recon`**.

---

### Phase 2: Deterministic Baseline Reconnaissance

#### Node 5: `recon`
- **Purpose:** Executes initial host and port reconnaissance against authorized targets.
- **Inputs:** `state["target"]`, `state["available_tools"]`.
- **Logic:**
  1. Identifies the primary discovery tool (default: `nmap`).
  2. Constructs an initial `ActionProposal(action_id="act-recon-001", tool_name="nmap", action_category="network_recon")`.
  3. Evaluates proposal against `PolicyEngine`.
  4. Pins the resolved IP address to prevent DNS rebinding.
  5. Dispatches tool via `tool_executor`.
  6. Stores raw output into `EvidenceVault`, generating a SHA-256 content address (`evidence_id`).
  7. Parses raw output via `NmapAdapter` into structured `open_port` and `service_version` observations.
- **Outputs Mutated:**
  - `discovered_assets`: Authorized host IP/domain appended.
  - `discovered_services`: Discovered ports and services (e.g. `{"port": 8080, "service": "http", "version": "Apache 2.4.49"}`).
  - `evidence_refs`: New evidence descriptor added.
  - `action_history`: Action fingerprint logged.
- **Transition:** Fixed edge $\rightarrow$ **`normalize_observations`**.

---

#### Node 6: `normalize_observations`
- **Purpose:** Normalizes incoming observations and adjusts strategy state.
- **Logic:**
  - If `discovered_services` is non-empty and strategy is `INITIAL_RECON`, transitions strategy to `SERVICE_ENUMERATION`.
  - Re-evaluates `unauthorized_discovered_assets`: if new footholds or routes authorize previously quarantined targets, promotes them to `discovered_assets`.
- **Outputs Mutated:** `current_strategy`, `discovered_assets`, `unauthorized_discovered_assets`.
- **Transition:** Fixed edge $\rightarrow$ **`plan_action`** (enters the autonomous cognitive loop).

---

### Phase 3: The Autonomous ReAct Cognitive Loop

```mermaid
sequenceDiagram
    autonumber
    participant Node7 as Node 7: plan_action
    participant Bifrost as Bifrost Gateway (:8080)
    participant Node8 as Node 8: policy_gate
    participant Node9 as Node 9: execute_tool
    participant Target as Lab Target
    participant Vault as Evidence Vault
    participant Branch as Node 10 / 11 (Recovery or Finding)
    participant Node12 as Node 12: evaluate_completion

    Note over Node7,Node12: Iteration Cycle Start
    Node7->>Node7: Budget increment (iterations += 1, model_calls += 1)
    Node7->>Node7: ToolSelector shortlists top 5 relevant tools
    Node7->>Bifrost: POST /v1/chat/completions (format_planning_prompt)
    Bifrost-->>Node7: AssessmentDecision (EXECUTE_ACTION / CONCLUDE)
    
    alt Decision: CONCLUDE / Objective Met
        Node7->>Node12: evaluate_completion
    else Decision: EXECUTE_ACTION (ActionProposal)
        Node7->>Node8: policy_gate
        Node8->>Node8: Verify Target CIDR, Port, Tokens & Pin DNS
        alt Policy DENIED
            Node8->>Vault: Write Policy Denial to Merkle Ledger
            Node8->>Node12: evaluate_completion (Action Denied)
        else Policy APPROVED
            Node8->>Node9: execute_tool
            Node9->>Target: Execute Sandboxed Process (Nuclei / Ffuf / HTTP)
            Target-->>Node9: stdout / stderr / exit code
            Node9->>Vault: Redact Secrets & Store Artifact (SHA-256)
            alt Tool Failed (exit_code != 0 or Timeout)
                Node9->>Branch: Node 10: adaptive_recovery
                Branch->>Branch: Diagnose Error & Apply Backoff
                Branch->>Node12: evaluate_completion
            else Tool Succeeded (exit_code == 0)
                Node9->>Branch: Node 11: verify_finding
                Branch->>Branch: 3-Layer Verification (Integrity -> Validity -> Exploit)
                Branch->>Node12: evaluate_completion
            end
        end
    end

    Node12->>Node12: Evaluate Objective, Proof Tiers & Budgets
    alt is_completed == True
        Node12->>Node12: Route to Node 13: report
    else is_completed == False
        Node12->>Node7: LOOP BACK TO plan_action
    end
```

---

#### Node 7: `plan_action`
- **Purpose:** Engages the LLM through the Bifrost Gateway to choose the next security action.
- **Mechanics:**
  1. **Budget Accounting:** Increments `budget.iterations_used` and `budget.model_calls_used`.
  2. **Cancellation Check:** Checks if an asynchronous cancellation request arrived; if so, terminates cleanly with `status="CANCELLED"`.
  3. **Context Management:** `ContextManager` formats a token-capped prompt with sliding-window history.
  4. **Tool Shortlisting:** Uses `ToolSelector` to rank tools based on discovered services (e.g. if port 80/8888 is Apache HTTPD, selects `nuclei`, `http_probe`, `ffuf`).
  5. **Bifrost Call:** Calls `self.model_gateway(prompt)`:
     - Dispatches HTTP POST to `http://bifrost:8080/v1/chat/completions`.
     - Primary model: `gpt-4o` / `claude-3-5-sonnet`.
     - Automatic failover: `groq/openai/gpt-oss-20b` or secondary provider.
     - Enforces JSON output schema conforming to Pydantic model `AssessmentDecision`.
  6. **Anti-Hallucination Guard:** Validates that the proposed tool exists in `ToolRegistry`. Rejects unknown tools immediately.
  7. **Deduplication Check:** Checks action fingerprint against `action_history`. If identical to a previously executed action, flags duplicate and asks for an alternative.
- **Conditional Branch (`_should_continue_from_plan`):**
  - If `completion.is_completed == True` $\rightarrow$ **`report`**.
  - If `current_action` proposed $\rightarrow$ **`policy_gate`**.
  - If no action proposed $\rightarrow$ **`evaluate_completion`**.

---

#### Node 8: `policy_gate`
- **Purpose:** Strict, zero-trust deterministic security barrier prior to command execution.
- **Inputs:** `state["current_action"]`, `self.scope`, `state["footholds"]`.
- **Validation Pipeline:**
  1. **Scope Subnet & Host Matching:** Target IP/hostname must resolve inside authorized CIDRs.
  2. **Explicit Denylist Check:** Destination must not match any entry in `scope.targets.denied_hosts`.
  3. **Port Enforcement:** Destination port must match `scope.ports.allowed_ports`.
  4. **Command Token Sanitization:** Verifies argument strings do not contain shell escape characters (`;`, `&&`, `|`, `` ` ``, `$()`, `>`, `<`).
  5. **DNS Pinning:** Resolves target hostname and pins the concrete IP address in `state["resolved_ip"]`.
- **On Denial:**
  - Appends record to `state["blocked_actions"]`.
  - Appends cryptographic denial entry to `ledger.jsonl`.
  - Clears `current_action`.
- **Conditional Branch (`_should_continue_from_policy`):**
  - If `current_action` remains approved $\rightarrow$ **`execute_tool`**.
  - If blocked $\rightarrow$ **`evaluate_completion`**.

---

#### Node 9: `execute_tool`
- **Purpose:** Dispatches approved tool commands in an isolated subprocess.
- **Mechanics:**
  1. Replaces target hostname in arguments with the pinned `resolved_ip`.
  2. Checks `EvidenceVault` to ensure this exact action hasn't already been executed (caching / replay protection).
  3. Executes process via `ProcessRunner` (`subprocess.Popen` with argument list, `shell=False`, timeout cap).
  4. Captures `retcode`, `stdout`, and `stderr`.
  5. Passes output through `SecretRedactor` to strip credentials.
  6. Writes content to `EvidenceVault` on disk; generates SHA-256 fingerprint (`evidence_id`).
  7. Appends execution event to Merkle ledger.
  8. If execution succeeded (`retcode == 0`), parses tool output via the corresponding adapter into typed `Observation` objects.
- **Conditional Branch (`_should_continue_from_execute`):**
  - If tool failed (`retcode != 0` or timeout) $\rightarrow$ **`adaptive_recovery`**.
  - If tool succeeded $\rightarrow$ **`verify_finding`**.

---

### Phase 4: Branching — Recovery vs. Finding Verification

#### Node 10: `adaptive_recovery` (Tool Failure Branch)
- **Purpose:** Diagnoses failure root causes and prevents infinite error cycles.
- **Mechanics:**
  1. **Deterministic Diagnosis (`engine/nodes/diagnose_failure.py`):**  
     Categorizes error output into standard failure types:
     - `TIMEOUT`: Target unresponsive or rate-limiting.
     - `CONNECTION_REFUSED`: Service down or port closed.
     - `AUTH_REQUIRED`: HTTP 401/403 barrier.
     - `DEPENDENCY_MISSING`: Tool binary or wordlist missing.
  2. **Exponential Backoff:** Computes backoff delay:
     $$\text{backoff} = \min(30.0, 2.0^{\text{consecutive\_failures}})$$
  3. **Consecutive Failure Counter:** Increments `recovery.consecutive_failures`.
  4. **Circuit Breaker:** If `consecutive_failures >= max_consecutive_failures` (default: 3):
     - Halts the run cleanly.
     - Sets `status="PARTIAL_SUCCESS"` (if prior findings exist) or `"FAILED"`.
     - Sets actionable `stop_reason`.
  5. **Strategy Steering:** If alternative tools can fulfill the requirement (e.g. if `nuclei` failed, steer to `http_probe`), mutates `current_strategy`.
- **Transition:** Fixed edge $\rightarrow$ **`evaluate_completion`**.

---

#### Node 11: `verify_finding` (Tool Success Branch)
- **Purpose:** Validates candidate findings against technical evidence before acceptance.
- **Mechanics:**
  1. Scans new observations for `observation_type == "vuln_candidate"`.
  2. Deduplicates against existing findings in `state["findings"]`.
  3. **Executes 3-Layer Verification Pipeline:**
     - **Layer 1 (Integrity):** Re-verifies SHA-256 hash of `raw_evidence_id` in `EvidenceVault`.
     - **Layer 2 (Validity):** Verifies vulnerability template signature and CVE identifiers.
     - **Layer 3 (Exploitability):** Runs reproducer `curl` command against the target; verifies the live response matches the vulnerability claim.
  4. **Promotion:**
     - If all 3 layers pass: Promotes finding to `CONFIRMED`.
     - Computes CVSS v3.1 base score and vector (`core/reporting/cvss.py`).
     - Injects remediation steps from `core/reporting/remediation.py`.
     - Appends finding to `state["findings"]`.
     - If exploitation provides host access, issues a `FootholdEvidence` token to unlock subsequent network pivots.
     - If verification fails: Appends to `state["rejected_findings"]`.
- **Transition:** Fixed edge $\rightarrow$ **`evaluate_completion`**.

---

### Phase 5: Loop Evaluation & Termination

#### Node 12: `evaluate_completion`
- **Purpose:** Determines whether the assessment has satisfied its goals or exhausted limits.
- **Evaluation Criteria:**
  1. **Goal Satisfaction:**
     - If objective is `find_cve`, checks whether at least one verified finding with a CVE exists.
     - If objective is `multi_step`, checks whether the full authorized chain of actions has been executed.
     - If objective is `exploit_rce`, verifies valid foothold token exists.
  2. **Budget Ceilings:**
     - `iterations_used >= max_iterations`
     - `model_calls_used >= max_model_calls`
     - `elapsed_seconds >= max_duration_seconds`
  3. **Recovery Limits:**
     - `consecutive_failures >= max_consecutive_failures`
  4. **Cancellation Signal:**
     - Explicit user cancellation request.
- **Output:** Mutates `state["completion"]`:
  ```python
  CompletionEvaluation(
      is_completed=True,  # or False
      outcome="SUCCESS" | "PARTIAL_SUCCESS" | "FAILED" | "CANCELLED",
      summary="..."
  )
  ```
- **Conditional Branch (`_should_continue_from_completion`):**
  - If `is_completed == True` $\rightarrow$ **`report`** (Exits loop).
  - If `is_completed == False` $\rightarrow$ **`plan_action`** (**Loops back to Node 7!**).

---

### Phase 6: Deliverable Generation & Teardown

#### Node 13: `report`
- **Purpose:** Terminal node producing verifiable deliverables and closing telemetry.
- **Outputs & Teardown:**
  1. Generates canonical Markdown report (`report.md`) via `ReportGenerator`.
  2. Exports styled PDF deliverable (`report.pdf`).
  3. Disconnects dynamically attached Docker networks established in `connectivity_setup`.
  4. Writes report files to `artifacts/<assessment_id>/`.
  5. Closes Langfuse trace with final token totals, finding counts, and terminal status.
  6. Sets `state["status"] = completion.outcome`.
- **Transition:** Fixed edge $\rightarrow$ **`END`**.

---

## 5. Graph Routing Decision Matrix

| Source Node | Guard Function | Criteria / State Condition | Destination Node |
| :--- | :--- | :--- | :--- |
| `validate_scope` | `_should_continue_from_scope` | `state["status"] == "FAILED"` | `report` |
| `validate_scope` | `_should_continue_from_scope` | `state["status"] != "FAILED"` | `preflight` |
| `preflight` | `_should_continue_from_preflight` | `state["status"] == "FAILED"` | `report` |
| `preflight` | `_should_continue_from_preflight` | `state["status"] != "FAILED"` | `environment_discovery` |
| `environment_discovery` | *(Fixed Edge)* | Discovery completed | `connectivity_setup` |
| `connectivity_setup` | *(Fixed Edge)* | Network routes attached & verified | `recon` |
| `recon` | *(Fixed Edge)* | Initial port scan completed | `normalize_observations` |
| `normalize_observations` | *(Fixed Edge)* | Assets normalized & strategy updated | `plan_action` |
| `plan_action` | `_should_continue_from_plan` | `completion.is_completed == True` | `report` |
| `plan_action` | `_should_continue_from_plan` | `state["current_action"] is not None` | `policy_gate` |
| `plan_action` | `_should_continue_from_plan` | `state["current_action"] is None` | `evaluate_completion` |
| `policy_gate` | `_should_continue_from_policy` | Action approved (`current_action != None`) | `execute_tool` |
| `policy_gate` | `_should_continue_from_policy` | Action denied (`current_action == None`) | `evaluate_completion` |
| `execute_tool` | `_should_continue_from_execute` | `recovery.last_error` or tool failure | `adaptive_recovery` |
| `execute_tool` | `_should_continue_from_execute` | Tool exit code 0 & output captured | `verify_finding` |
| `adaptive_recovery` | *(Fixed Edge)* | Backoff delay & diagnosis recorded | `evaluate_completion` |
| `verify_finding` | *(Fixed Edge)* | 3-layer verification finished | `evaluate_completion` |
| `evaluate_completion`| `_should_continue_from_completion` | `completion.is_completed == True` | `report` |
| `evaluate_completion`| `_should_continue_from_completion` | `completion.is_completed == False` | **`plan_action` (LOOP)** |
| `report` | *(Fixed Edge)* | Deliverables exported & networks disconnected | **`END`** |

---

## 6. Context Engineering & Sliding-Window Compression

To ensure ARGUS can run multi-hour penetration testing scenarios without exceeding the LLM's context window (or incurring quadratic token costs), [`engine/context_manager.py`](file:///Users/ajaysingh/Documents/Open-source/argus/engine/context_manager.py) manages prompt context systematically:

1. **Sliding-Window Action History:** Keeps the last 5 executed actions in full detail. Older actions are summarized into compact high-level entries (e.g. `[Executed: act-recon-001 (nmap) -> 1 service found]`).
2. **Prioritized Finding Preservation:** Confirmed vulnerabilities and candidate observations are never truncated; they are stored in a dedicated high-priority context block.
3. **Hard Token Capping:** Truncates raw tool outputs before prompt injection, prioritizing stderr errors, HTTP status headers, and vulnerability matching lines.

---

## 7. Streaming, Checkpoints & Real-Time Telemetry

When `AssessmentRunner` executes the graph in [`apps/api/runner.py`](file:///Users/ajaysingh/Documents/Open-source/argus/apps/api/runner.py), it consumes the compiled workflow via LangGraph's streaming interface:

```python
for chunk in orchestrator.graph.stream(state, stream_mode="updates"):
    for node, update in chunk.items():
        state.update(update)

        # 1. Update SQLite assessment record
        self.database.update_assessment(assessment_id, state_json=json.dumps(state, default=str))

        # 2. Persist binary checkpoint for pause / resume
        chk_id = f"chk-{assessment_id}-{node}-{int(time.time() * 1000)}"
        self.database.save_checkpoint(
            checkpoint_id=chk_id,
            assessment_id=assessment_id,
            thread_id=f"thread-{assessment_id}",
            checkpoint_blob=json.dumps({"state": state, "node": node}, default=str).encode("utf-8"),
        )

        # 3. Emit real-time SSE event to frontend
        self._emit(assessment_id, "node_transition", node=str(node), data=snapshot)

        # 4. Check for operator pause request
        if self.database.is_pause_requested(assessment_id):
            self.database.update_assessment(assessment_id, status="PAUSED", resume_from_node=str(node))
            break
```

### Why this design is resilient:
- **Zero Data Loss on Crash:** If the server container terminates mid-run, `AssessmentRunner._load_resume_state()` reloads the last checkpoint from SQLite and restarts from that exact node without re-scanning.
- **Sub-Second Frontend Synchronization:** The frontend's `useAssessmentStream` hook renders node transitions, tool output logs, and newly confirmed vulnerabilities in real time.
- **Safe Pause Boundaries:** Pausing never interrupts a running subprocess mid-packet; it cleanly completes the current node, checkpoints state, and safely pauses before the next iteration.
