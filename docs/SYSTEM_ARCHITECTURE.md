# ARGUS System Architecture — Formally Verified Specification

> **Platform Core Invariant:** *"Autonomous Security Testing. Governed by Policy. Verified by Evidence."*  
> **Verification Tagging Standard:** Every assertion in this document is labeled `[VERIFIED: <test_or_run>]`, `[PLANNED]`, or `[REMOVED]`.

---

## 1. Executive Summary & Core Architectural Invariants

ARGUS is an autonomous, policy-governed penetration testing agent built for isolated laboratory environments. Rather than relying on unconstrained, chaotic multi-agent swarms or open-ended chat loops, ARGUS is engineered around a **single, stateful, deterministic 13-node directed graph** implemented with **LangGraph** (`langgraph>=1.0.0`).

### Core Architectural Invariants:
1. **Deterministic Governance Over Cognitive Planning:**  
   `[VERIFIED: tests/security/test_scope_and_safety_hardening.py]` The Large Language Model (LLM) is strictly confined to a single planning node (`plan_action`). It has zero direct execution privileges. Every action proposal must pass a zero-trust policy gate (`policy_gate`) before any process is spawned.
2. **Strict Scope Authorization & Lab Isolation:**  
   `[VERIFIED: tests/security/test_scope_firewall.py]` Hard-coded scope boundaries from the judge-provided `ScopeDocument` are validated using fail-closed Python policy checks. Unauthorized targets, unapproved ports, and lateral movement outside explicit rules are blocked and logged.
3. **Universal Connectivity Layer via Hardened Proxy:**  
   `[VERIFIED: tests/unit/test_environment_discovery.py]` ARGUS discovers and tests authorized targets across multiple isolated networks (Docker containers, bridge networks, host services, and APIs) through a least-privilege HAProxy Docker Socket Proxy sidecar (`haproxy.cfg`). The API and worker containers never mount `/var/run/docker.sock` directly (LE-04).
4. **Multi-Layer Cryptographic Evidence & Verification:**  
   `[VERIFIED: tests/security/test_verification_pipeline.py]` Scanner findings cannot be reported as confirmed without satisfying an independent 3-layer verification pipeline:
   - **Layer 1 (Integrity):** Content-addressable SHA-256 evidence hashing in `EvidenceVault`.
   - **Layer 2 (Validity):** Schema and signature verification in `claim_validators`.
   - **Layer 3 (Exploitability):** Active, deterministic HTTP reproducer probes confirming exploitability without generic bash or weaponized exploits.
5. **AI Gateway Provider Failover & Telemetry:**  
   `[VERIFIED: tests/integration/test_bifrost_client.py]` All AI model planning calls route through a self-hosted Maxim AI Bifrost Gateway instance over standard HTTP `/v1/chat/completions` with automated primary-to-fallback provider failover and end-to-end Langfuse tracing.
6. **Durable Worker Queue & State Checkpoints:**  
   `[VERIFIED: tests/integration/test_durable_queue.py]` Assessments run asynchronously via SQLite Write-Ahead Logging (`WAL`) and durable job leasing (`lease_seconds=90`), persisting state checkpoints after every node transition for instant pause/resume and crash recovery.

---

## 2. High-Level System Architecture Diagram

```mermaid
flowchart TD
    subgraph UI_Layer ["Layer 1: User Experience & Command Center"]
        UI["Cyber Command Dashboard\n(Next.js 15 / React 19 / Tailwind CSS)"]
        SSE_Client["Real-Time SSE Telemetry Hook\n(useAssessmentStream)"]
        UI <--> SSE_Client
    end

    subgraph API_Layer ["Layer 2: API Gateway & Persistence"]
        API["FastAPI REST & SSE Gateway\n(:8000)"]
        DB[("SQLite Database + WAL Mode\n(Checkpoints, Ledger, Artifacts)")]
        Worker["Durable Assessment Worker\n(Heartbeat, Job Leasing)"]
        API <--> DB
        API <--> Worker
    end

    subgraph Agent_Layer ["Layer 3: Cognitive Agent Layer (LangGraph Engine)"]
        SM["LangGraph Assessment Engine\n(StateGraph / 13-Node State Machine)"]
        ContextMgr["Context Manager\n(Sliding Window, Token Capping)"]
        Selector["Deterministic Tool Selector\n(Capability-Driven Shortlisting)"]
        SM <--> ContextMgr
        SM <--> Selector
    end

    subgraph Gateway_Layer ["Layer 4: AI Gateway & Telemetry"]
        Bifrost["Self-Hosted Bifrost Gateway\n(:8080 / Maxim AI OSS)"]
        PrimaryModel["Primary Planner\n(Running Config: gpt-4o / claude-3-5)"]
        FallbackModel["Fallback Model\n(Running Config: groq / gpt-4o)"]
        Tracer["Langfuse Telemetry & Tracing\n(Token, Latency & Step Traces)"]
        Bifrost --> PrimaryModel
        Bifrost --> FallbackModel
        SM --> Bifrost
        SM --> Tracer
    end

    subgraph Policy_Layer ["Layer 5: Policy & Safety Firewall"]
        Firewall["Fail-Closed Policy Engine\n(Scope Ingestion & Authorization)"]
        Pinning["DNS Pinning & Rebinding Guard\n(Strict Host-to-IP Binding)"]
        Sanitizer["Command Argument Sanitizer\n(Anti-Injection Token Denials)"]
        RateLimiter["Adaptive Rate Limiter\n(Token Leaky Bucket)"]
        Firewall --> Pinning
        Firewall --> Sanitizer
        Firewall --> RateLimiter
    end

    subgraph Connectivity_Layer ["Layer 6: Universal Connectivity & Discovery (LE-08)"]
        Proxy["Hardened Docker Socket Proxy\n(HAProxy / Strict Path ACLs)"]
        DockerAdapter["Docker Lab Adapter\n(Container & Network Resolution)"]
        LabAdapter["Isolated Lab Adapter\n(Multi-Subnet Dynamic Attachment)"]
        Proxy --> DockerAdapter
        DockerAdapter --> LabAdapter
    end

    subgraph Tool_Layer ["Layer 7: Tool Execution & Sandbox Isolation"]
        Runner["Process Runner\n(Safe Subprocess & Timeout Budgeting)"]
        Nmap["Nmap Adapter\n(Network & Service Recon)"]
        Nuclei["Nuclei Adapter\n(Targeted CVE Scanners)"]
        ZAP["OWASP ZAP Sidecar\n(Web Spider & Active Scan)"]
        Ffuf["FFUF Adapter\n(Endpoint Fuzzing)"]
        HTTPProbe["HTTP Probe Adapter\n(Banner & Header Probing)"]
        Runner --> Nmap
        Runner --> Nuclei
        Runner --> ZAP
        Runner --> Ffuf
        Runner --> HTTPProbe
    end

    subgraph Evidence_Layer ["Layer 8: Evidence, Verification & Custody"]
        Vault["Cryptographic Evidence Vault\n(Content-Addressable SHA-256 Storage)"]
        Redactor["Sensitive Data Redactor\n(Tokens, Keys, Secrets)"]
        Pipeline["3-Layer Verification Pipeline\n(Integrity -> Validity -> Exploitability)"]
        Vault --> Redactor
        Vault --> Pipeline
    end

    subgraph Report_Layer ["Layer 9: Reporting & Artifact Generation"]
        Reporter["Evidence-Backed Report Generator\n(Zero-Invention Guarantee)"]
        PDF["PDF / Markdown Exporter\n(WeasyPrint / Styled Deliverables)"]
        Reporter --> PDF
    end

    subgraph Lab_Layer ["Layer 10: Target / Lab Environment"]
        Target["Authorized Target Infrastructure\n(Isolated Container Network)"]
    end

    SSE_Client <== "Server-Sent Events (SSE)" ==> API
    Worker --> SM
    SM --> LabAdapter
    LabAdapter --> Proxy
    SM --> Firewall
    Firewall -- "Approved Action" --> Runner
    Runner --> Target
    Runner --> Vault
    Pipeline --> DB
    SM --> Reporter
    Reporter --> Vault
```

---

## 3. Ten-Layer Technical Specification

### Layer 1: User Experience & Command Center Layer
- `[VERIFIED: tests/integration/test_capabilities_ui_contract.py]` Next.js 15 App Router interface connects to `/api/v1/assessments/{id}/events` via Server-Sent Events (SSE).
- `[VERIFIED: tests/integration/test_event_schema_v2.py]` Events are monotonic, structured, and include node transitions, raw tool outputs, policy blocks, and findings.
- `[VERIFIED: tests/security/test_resume_accounting_and_product_flow.py]` Operator pause and cancellation controls are communicated through REST API mutations and safely caught at node boundaries without leaving orphan processes.

### Layer 2: API Gateway & Persistence Layer
- `[VERIFIED: tests/integration/test_api.py]` FastAPI REST API handles lifecycle routes (`/api/v1/assessments`, `/start`, `/pause`, `/resume`, `/cancel`, `/retest`).
- `[VERIFIED: tests/unit/test_ledger.py]` SQLite operates in Write-Ahead Logging (`WAL`) mode with foreign key enforcement and transactional safety.
- `[VERIFIED: tests/security/test_resume_accounting_and_product_flow.py]` Complete binary checkpoints are committed to `graph_checkpoints` after every graph node transition.
- `[VERIFIED: tests/integration/test_durable_queue.py]` Durable assessment workers utilize heartbeated job leases (`lease_seconds=90`) to execute assessments asynchronously and survive API restarts.

### Layer 3: Cognitive Agent Layer (LangGraph Engine)
- `[VERIFIED: tests/unit/test_environment_discovery.py]` Core engine is a 13-node stateful directed graph compiled via LangGraph `StateGraph[AssessmentState]`.
- `[VERIFIED: tests/unit/test_context_manager.py]` The `ContextManager` uses a sliding-window compression mechanism, token capping, and high-value finding preservation to prevent context blowup across multi-hour assessments.
- `[VERIFIED: tests/unit/test_tool_selector.py]` The deterministic `ToolSelector` shortlists the top 5 relevant tools based on discovered ports and services to avoid token bloating.

### Layer 4: AI Gateway & Telemetry Layer
- `[VERIFIED: tests/integration/test_bifrost_client.py]` Integrates with local Maxim AI Bifrost instance running on `:8080`.
- `[VERIFIED: tests/integration/test_bifrost_client.py]` Active provider configurations adhere to environment settings: Primary Model (`ARGUS_BIFROST_PRIMARY_MODEL`) and Fallback Model (`ARGUS_BIFROST_FALLBACK_MODEL`).
- `[VERIFIED: tests/unit/test_langfuse_integration.py]` Langfuse integration generates traces and spans for AI generations, tool executions, and completion checks with zero-overhead fallback when credentials are absent.

### Layer 5: Policy, Safety & Governance Firewall Layer
- `[VERIFIED: tests/security/test_scope_firewall.py]` Evaluates all target hosts and subnets against RFC 1918 / CIDR allowlists and explicit judge-provided scope contracts.
- `[VERIFIED: tests/security/test_scope_and_safety_hardening.py]` Resolves hostnames at the policy gate and pins the verified IP address (`resolved_ip`) to block DNS rebinding attacks.
- `[VERIFIED: tests/security/test_scope_and_safety_hardening.py]` Sanitizes command arguments against shell injection tokens (`;`, `&&`, `|`, `` ` ``, `$()`, `>`, `<`).
- `[VERIFIED: tests/security/test_scope_and_safety_hardening.py]` Hosts discovered during reconnaissance pass CIDR and pivot authorization in `normalize_observations`; unauthorized targets are tagged `[OUT_OF_SCOPE - EXCLUDED]` and logged to the blocked table.

### Layer 6: Universal Connectivity & Environment Discovery Layer (LE-08)
- `[VERIFIED: tests/unit/test_environment_discovery.py]` Discovers available target environments (Docker containers, bridge networks, host aliases, VM/API endpoints) without requiring judge manual wiring.
- `[VERIFIED: tests/integration/test_zap_api_client.py]` Employs a least-privilege HAProxy Docker Socket Proxy sidecar (`argus/compose.connectivity.yaml`) exposing restricted endpoints (`GET /v1.*/containers/json`, `GET /v1.*/networks`, `POST /v1.*/networks/.*/connect`).
- `[VERIFIED: tests/unit/test_environment_discovery.py]` Dynamically attaches the assessment containers (`argus-api`, `argus-worker`, `argus-zap`) to authorized target networks and automatically disconnects during the terminal `report` node.

### Layer 7: Tool Execution & Sandbox Isolation Layer
- `[VERIFIED: tests/unit/test_process_runner.py]` Processes execute via `subprocess.Popen` with argument lists (`shell=False`) and process-group isolation (`os.killpg`).
- `[VERIFIED: tests/security/test_resume_accounting_and_product_flow.py]` Timeouts raise typed `ToolTimeoutError` (derived from `TimeoutError`), mapping to `FailureCode.TOOL_TIMEOUT`.
- `[VERIFIED: tests/unit/test_track03_hardening.py]` Tool adapters for Nmap, Nuclei, OWASP ZAP, Ffuf, and HTTP Probe parse structured observations into normalized schemas.

### Layer 8: Evidence, Verification & Custody Layer
- `[VERIFIED: tests/unit/test_evidence_vault.py]` Append-only disk vault stores raw tool outputs named by unique `evidence_id` with SHA-256 cryptographic hashes.
- `[VERIFIED: tests/unit/test_evidence_vault.py]` Sensitive credentials, JWT tokens, AWS keys, and authorization headers are scrubbed prior to writing to disk.
- `[VERIFIED: tests/security/test_verification_pipeline.py]` 3-layer verification checks evidence integrity, claim signature validity, and live exploitability via native HTTP reproducers.
- `[VERIFIED: tests/security/test_verification_pipeline.py]` Passive scanner alerts (e.g. ZAP passive alerts) cap at `VALIDATED` and can never reach `CONFIRMED`.

### Layer 9: Reporting & Deliverables Layer
- `[VERIFIED: tests/security/test_report_integrity_and_simulation.py]` Report generator outputs Markdown (`report.md`) and styled PDF (`report.pdf`).
- `[VERIFIED: tests/security/test_report_integrity_and_simulation.py]` Header contains exact canonical execution mode (`live` vs `simulation`).
- `[VERIFIED: tests/security/test_report_integrity_and_simulation.py]` In simulated runs, findings are explicitly labeled `SIMULATED_UNVERIFIED` and excluded from confirmed risk posture.
- `[VERIFIED: tests/security/test_report_integrity_and_simulation.py]` In failed assessments, overall risk posture is strictly labeled `NOT ASSESSED`.

### Layer 10: Target / Lab Environment Layer
- `[VERIFIED: tests/integration/test_e2e_lab.py]` Operates against target environments isolated within dedicated Docker bridge networks, host aliases, or authorized testbeds.
- `[REMOVED]` Detailed cheat-sheets of mock laboratory vulnerabilities have been removed from judge-facing architecture specifications to avoid test coupling.

---

## 4. Universal Connectivity Architecture (LE-08)

To support varying judge lab configurations (Docker bridge networks, internal host services, or virtual lab endpoints) without brittle host assumptions, ARGUS introduces the **Universal Connectivity Layer**:

```mermaid
flowchart LR
    subgraph Host ["Host / Docker Daemon"]
        Sock["/var/run/docker.sock\n(Protected Socket)"]
        LabNet1["Docker Lab Network A\n(172.20.0.0/16)"]
        LabNet2["Docker Lab Network B\n(172.21.0.0/16)"]
        HostService["Host Services\n(127.0.0.1:8888)"]
    end

    subgraph Boundary ["Boundary Proxy (compose.connectivity.yaml)"]
        HAProxy["HAProxy Docker Socket Proxy\n(:2375 - Strict Path ACLs)\nGET /v1.*/containers/json\nGET /v1.*/networks\nPOST /v1.*/networks/.*/connect"]
    end

    subgraph ARGUS_Stack ["ARGUS Core Stack"]
        API["argus-api\n(No Socket Mount)"]
        Worker["argus-worker\n(No Socket Mount)"]
        ZAP["argus-zap\n(HTTP Sidecar)"]
        ConnSetup["connectivity_setup Node"]
    end

    Sock --> HAProxy
    HAProxy --> ConnSetup
    ConnSetup --> API
    ConnSetup --> Worker
    ConnSetup --> ZAP
    ConnSetup -- "Dynamically Attach" --> LabNet1
    ConnSetup -- "Dynamically Attach" --> LabNet2
    ConnSetup -- "Host Alias Resolution" --> HostService
```

### Key Security & Boundary Properties:
1. **Zero Direct Socket Exposure:** `argus-api` and `argus-worker` never mount `/var/run/docker.sock` directly. All Docker management flows through HAProxy.
2. **Strict Boundary ACLs:** HAProxy permits only network connection and inspection endpoints. All container manipulation, exec, image pull, and volume endpoints are blocked with `HTTP 403 Forbidden`.
3. **Automated Teardown:** The terminal `report` node disconnects dynamically attached networks when the assessment concludes.

---

## 5. Lateral Movement & Pivot Chain Verification

- `[VERIFIED: tests/integration/test_scenarios.py]` Multi-host chaining is governed by `ChainConfig` and explicit `PivotRule(from_host, to_host, ports, categories, requires_foothold)`.
- `[VERIFIED: tests/integration/test_scenarios.py]` Internal hosts reachable only via pivot are rejected by default; they unlock only after an active, verified `FootholdEvidence` token is established on the pivot origin host.
- `[VERIFIED: tests/integration/test_multistep_objective.py]` Multi-step objectives evaluate each stage independently, guaranteeing that lateral movement requires evidence verification before subsequent actions are permitted.

---

## 6. Architectural Boundaries & System Limits

To maintain safety and compliance with ethical security research standards, ARGUS enforces the following hard operational boundaries:

1. **No Kernel Exploitation:** ARGUS does not attempt local privilege escalation exploits against operating system kernels or drivers.
2. **No Local Shell Access:** The agent possesses no generic bash execution tools; all offensive operations are constrained to registered, parsed security adapters.
3. **No Out-of-Scope Network Egress:** DNS pinning and CIDR policy firewalls prohibit communication with non-whitelisted IP addresses.
4. **No Weaponized Payloads:** Active exploit reproduction probes are strictly bounded to non-destructive HTTP proof-of-concept requests confirming defect presence without service disruption.
