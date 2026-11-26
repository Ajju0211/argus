<p align="center">
  <img src="apps/web/public/argus_logo.png" alt="ARGUS Logo" width="220" />
</p>

<h1 align="center">ARGUS — Autonomous Penetration Testing Platform</h1>

<p align="center">
  <strong>"Autonomous Security Testing. Governed by Policy. Verified by Evidence."</strong>
</p>

<p align="center">
  <a href="https://python.org"><img src="https://img.shields.io/badge/Python-3.12-3776AB?style=flat&logo=python&logoColor=white" alt="Python 3.12" /></a>
  <a href="https://langchain-ai.github.io/langgraph/"><img src="https://img.shields.io/badge/LangGraph-1.2+-blue?style=flat&logo=langchain&logoColor=white" alt="LangGraph 1.2+" /></a>
  <a href="https://nextjs.org"><img src="https://img.shields.io/badge/Next.js-15_(React_19)-black?style=flat&logo=next.js&logoColor=white" alt="Next.js 15" /></a>
  <a href="https://fastapi.tiangolo.com"><img src="https://img.shields.io/badge/FastAPI-0.115+-009688?style=flat&logo=fastapi&logoColor=white" alt="FastAPI" /></a>
  <a href="https://github.com/maximhq/bifrost"><img src="https://img.shields.io/badge/Bifrost_AI_Gateway-OSS_%3A8080-8A2BE2?style=flat" alt="Bifrost AI Gateway" /></a>
  <a href="https://langfuse.com"><img src="https://img.shields.io/badge/Langfuse-Telemetry_%26_Tracing-orange?style=flat" alt="Langfuse" /></a>
  <a href="https://docker.com"><img src="https://img.shields.io/badge/Docker_Compose-Supported-2496ED?style=flat&logo=docker&logoColor=white" alt="Docker" /></a>
  <a href="https://pytest.org"><img src="https://img.shields.io/badge/Tests-223_Passing-brightgreen?style=flat&logo=pytest&logoColor=white" alt="Tests 223 Passing" /></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/Policy_Firewall-Fail--Closed-crimson?style=flat" alt="Fail Closed Policy" /></a>
</p>

---

> [!CAUTION]
> **LEGAL & ETHICAL NOTICE: FOR RESEARCH & AUTHORIZED TESTING ONLY**  
> ARGUS is a specialized offensive security research framework created for **Geek Room / Global AI Hackathon 2026 (Track A: Challenge 03)**. It is designed **exclusively** for authorized penetration testing against targets you own or have explicit written permission (Rules of Engagement) to assess. Unauthorized scanning, probing, or attacking of third-party networks without mutual authorization is illegal. The developers assume no liability for misuse.

---

## 📑 Table of Contents

- [🎯 What is ARGUS & Why Does It Exist?](#-what-is-argus--why-does-it-exist)
- [📦 How Many Things Are Inside (System Metrics)](#-how-many-things-are-inside-system-metrics)
- [🛠️ Complete Technology Stack](#️-complete-technology-stack)
- [🧰 Integrated Security Tools & Capabilities](#-integrated-security-tools--capabilities)
- [🚀 Quick Start (Run It as Easily as Possible)](#-quick-start-run-it-as-easily-as-possible)
- [🏗️ System Architecture (Layer-by-Layer)](#️-system-architecture-layer-by-layer)
- [🔄 The LangGraph Autonomous Loop (From Scratch)](#-the-langgraph-autonomous-loop-from-scratch)
- [🌉 Maxim AI Bifrost Integration (Self-Hosted OSS)](#-maxim-ai-bifrost-integration-self-hosted-oss)
- [🔍 Langfuse Observability & Tracing](#-langfuse-observability--tracing)
- [🛡️ Policy Firewall & Anti-Rebinding Guard](#️-policy-firewall--anti-rebinding-guard)
- [🔬 3-Layer Proof Verification (Anti-Hallucination)](#-3-layer-proof-verification-anti-hallucination)
- [📊 Benchmark Target Matrix & Results](#-benchmark-target-matrix--results)
- [📁 Repository Structure & Documentation Index](#-repository-structure--documentation-index)

---

## 🎯 What is ARGUS & Why Does It Exist?

Autonomous LLM security agents frequently suffer from four critical vulnerabilities:
1. **Uncontrolled Hallucination:** Agents report phantom CVEs and invent command outputs.
2. **Scope Escapes & Collateral Blast Radius:** Agents attack third parties, execute unapproved commands, or fall victim to DNS rebinding.
3. **Unbounded Infinite Loops:** Free-form multi-agent swarms talk in circles, blow through token budgets, and never conclude.
4. **Zero Forensic Custody:** Reports lack reproducible `curl` commands and cryptographic proof of work.

**ARGUS solves all four problems.** It eliminates multi-agent swarms in favor of a **single, deterministic, stateful LangGraph execution machine**. The LLM proposes actions, but has **zero direct execution authority**. Every action must pass a **fail-closed hardware-strict Policy Firewall**, execute in an **isolated sandbox**, verify observations through a **3-Layer verification pipeline**, and record raw technical proof into an **append-only SHA-256 Evidence Vault**.

### 💼 Primary Real-World Use Cases:
- **Continuous Autonomous Penetration Testing (DevSecOps):** Automatically audit staging and pre-production environments on every release.
- **Red Team Attack Surface Discovery & Active Probing:** Uncover hidden endpoints, open services, outdated server versions, and exploit chains.
- **Zero-Hallucination Vulnerability Audits:** Generate client-ready reports where every single vulnerability includes a copy-pasteable `curl` reproduction command and cryptographic hash.
- **Safe Testing in Regulated / Air-Gapped Environments:** Restrict scans with strict CIDR subnets, port whitelists, and rate limits.

---

## 📦 How Many Things Are Inside (System Metrics)

| Dimension | Count / Metric | Details |
| :--- | :--- | :--- |
| **Architectural Layers** | **9 Layers** | User HUD $\rightarrow$ API Gateway $\rightarrow$ LangGraph $\rightarrow$ Bifrost $\rightarrow$ Policy $\rightarrow$ Tool Sandbox $\rightarrow$ Vault $\rightarrow$ Reports $\rightarrow$ Mock Lab |
| **LangGraph Nodes** | **11 Nodes** | `validate_scope`, `preflight`, `recon`, `normalize_observations`, `plan_action`, `policy_gate`, `execute_tool`, `adaptive_recovery`, `verify_finding`, `evaluate_completion`, `report` |
| **Conditional Graph Edges** | **5 Edges** | Scope check, preflight check, plan decision, policy gate, tool failure/recovery, and objective loopback |
| **Integrated Tool Adapters** | **5 Adapters** | Nmap, Nuclei, OWASP ZAP, Ffuf, HTTP Probe |
| **Target Lab Vulnerabilities** | **12 Flaws** | Real Apache 2.4.49 (CVE-2021-41773 & CVE-2021-42013 RCE), CGI ping command injection, exposed `.env`, db SQL dumps, directory listing |
| **Passing Test Suite** | **223 Tests** | 100% automated pytest coverage across unit, security policy, and integration test tracks |
| **Benchmark Evaluation Matrix** | **6 Targets** | `clean-nginx`, `lab-apache`, `juice-shop`, `auth-wall`, `multistep`, `negative-control` |
| **Finding Verification Tiers** | **3 Layers** | Layer 1: Integrity (SHA-256) $\rightarrow$ Layer 2: Validity (Signature) $\rightarrow$ Layer 3: Exploitability (`curl` repro) |
| **Deliverables Generated** | **4 Formats** | Real-time Cyber HUD, Executive Markdown (`report.md`), Styled PDF (`report.pdf`), Audit Trail (`trace.jsonl`) |

---

## 🛠️ Complete Technology Stack

```
┌──────────────────────────────────────────────────────────────────────────────────┐
│                               ARGUS TECH STACK                                   │
├──────────────────────┬───────────────────────────────────────────────────────────┤
│ Frontend (Command)   │ Next.js 15, React 19, Tailwind CSS, TypeScript, SSE       │
│ Backend & Persistence│ FastAPI, Uvicorn, Python 3.12, SQLite (WAL mode), uv       │
│ Agent Orchestration  │ LangGraph 1.2+, Pydantic v2, TypedDict State Machine      │
│ AI Gateway           │ Maxim AI Bifrost (Self-Hosted OSS on :8080), HTTPX        │
│ Upstream Models      │ Anthropic Claude 3.5 Sonnet (Primary) ➔ OpenAI GPT-4o    │
│ Observability        │ Langfuse (Traces, Generations, Tool Spans, Token Budgets) │
│ Security Tooling     │ Nmap, ProjectDiscovery Nuclei, OWASP ZAP, Ffuf, HTTPX     │
│ Evidence & Cryptography│ SHA-256 Hashing, Merkle Tree Ledger, Secret Redactor   │
│ Reporting Engine     │ Markdown Exporter, WeasyPrint, Jinja2, CVSS v3.1 Engine   │
│ Containerization     │ Docker, Docker Compose, Multi-stage Linux images          │
└──────────────────────┴───────────────────────────────────────────────────────────┘
```

---

## 🧰 Integrated Security Tools & Capabilities

ARGUS orchestrates a battle-tested arsenal of security tools through modular adapters (`core/executor/tool_registry.py` & `integrations/tools/`):

1. **`Nmap` (`NmapAdapter`):** Network surface discovery, TCP SYN scanning, port enumeration, OS detection, and service banner analysis.
2. **`Nuclei` (`NucleiAdapter`):** Fast, template-driven vulnerability scanner with curated YAML templates. Identifies CVEs, verifies exploits, and outputs reproducible `curl` commands.
3. **`OWASP ZAP` (`ZapAdapter` & `ZapApiClient`):** Enterprise-grade web application vulnerability scanner running as a dedicated Docker sidecar (`:8081`). Executes automated spidering and passive security rule checking.
4. **`Ffuf` (`FfufAdapter`):** High-speed web fuzzer for hidden directory discovery, backup file brute-forcing, and endpoint parameter hunting.
5. **`HTTP Probe` (`HttpProbeAdapter`):** Custom high-reliability HTTP probing client for status checks, banner grabbing, response matching, and open redirect defenses.
6. **`Maxim AI Bifrost` (AI Gateway on `:8080`):** Acts as the unified AI inference broker. Handles BYO API keys, automated fallback failover, token tracking, and structured Pydantic JSON enforcement.
7. **`Langfuse` (Observability):** End-to-end tracing capturing LLM prompts, reasoning steps, tool execution durations, return codes, and policy firewall gate evaluations.

---

## 🚀 Quick Start (Run It as Easily as Possible)

### Method 1: The One-Command Docker Boot (Recommended)

Get the complete platform running in under 2 minutes:

```bash
# 1. Clone the repository
git clone https://github.com/Ajju0211/argus.git
cd argus

# 2. Copy the environment configuration
cp .env.example .env

# 3. Add your LLM API Key to .env (Anthropic Claude or OpenAI GPT-4o)
# Note: For free offline testing without any API keys, leave ARGUS_SIMULATION_MODE=true!
# For live scanning against the lab, set ARGUS_SIMULATION_MODE=false and provide ANTHROPIC_API_KEY.

# 4. Start all 5 services with Docker Compose
docker compose up --build
```

### 🌐 Accessing Running Services:
| Service | URL | Default Credentials / Purpose |
| :--- | :--- | :--- |
| **Cyber Command Dashboard** | [`http://localhost:3000`](http://localhost:3000) | Main interface: click **"New Assessment"** $\rightarrow$ select preset $\rightarrow$ **"Engage Agent"** |
| **Bifrost AI Gateway Web UI** | [`http://localhost:8080`](http://localhost:8080) | Setup token: `argus-admin-token-2026` (Monitor live AI routing) |
| **FastAPI REST API Docs** | [`http://localhost:8000/docs`](http://localhost:8000/docs) | Interactive Swagger documentation for all endpoints |
| **Mock Vulnerable Target Lab** | [`http://localhost:8888`](http://localhost:8888) | The pre-configured Apache 2.4.49 vulnerable testbed |
| **OWASP ZAP Sidecar API** | [`http://localhost:8081`](http://localhost:8081) | Internal headless security daemon |

---

### 🎮 Running Your First Live Assessment in 30 Seconds:
1. Open [`http://localhost:3000`](http://localhost:3000) in your browser.
2. Click **"New Assessment"** in the top navigation bar.
3. Paste this scope into the scope box (the lab is reachable from the API container as `mock-target-lab`):

   ```yaml
   schema_version: "1.0"
   assessment_id: "asm-judge-lab-demo"
   targets:
     allowed_hosts: ["mock-target-lab"]
   ports:
     allowed_ports: [8080]
   actions:
     allowed_categories: ["network_recon", "service_fingerprint", "web_crawl", "passive_vuln_scan", "active_template_check"]
   ```

4. Review the read-back, choose **"Upgrade to active exploitation"** so CVE reproduction is permitted, then click **"Engage Agent"**.
5. Watch the real-time Cyber HUD display live node transitions, agent reasoning steps, tool output streams, and verified CVE findings!

> Host access to the mock lab is available at [`http://localhost:8888`](http://localhost:8888) for manual verification. Do **not** use `localhost`/`127.0.0.1` as the assessment target: ARGUS's SEC-01 guard intentionally default-denies loopback, and the API container must reach the lab by its in-network hostname.

---

### Method 2: Local Development Setup (Without Docker)

If you prefer to run ARGUS directly on macOS or Linux with `uv`:

```bash
# 1. Create and activate a Python 3.12 virtual environment
uv venv --python 3.12 .venv
source .venv/bin/activate

# 2. Install dependencies in editable mode
uv pip install -e ".[dev]"

# 3. Run the automated test suite (223 passing tests)
pytest tests/ -v

# 4. Start the local dev stack (API + Dashboard)
./scripts/dev.sh
```

---

## 🏗️ System Architecture (Layer-by-Layer)

ARGUS is built with a **strict layer-wise architecture** where each tier possesses a single, clearly bounded responsibility:

```mermaid
flowchart TD
    subgraph UI_Layer ["Layer 1: User Experience & Command Center"]
        UI["Cyber Command Dashboard\n(Next.js 15 / React 19)"]
        SSE["useAssessmentStream\n(Monotonic Event Source)"]
        UI <--> SSE
    end

    subgraph API_Layer ["Layer 2: API Gateway & Persistence"]
        API["FastAPI REST & SSE Gateway (:8000)"]
        DB[("SQLite WAL Mode\n(Checkpoints & Ledger)")]
        Worker["Durable Background Worker\n(Lease & Heartbeat)"]
        API <--> DB
        API <--> Worker
    end

    subgraph Agent_Layer ["Layer 3: Cognitive Agent Layer"]
        Graph["LangGraph 11-Node State Engine"]
        PromptEngine["Planning Prompt Engine"]
        ToolSelect["ToolSelector Shortlist"]
        Graph <--> PromptEngine
        Graph <--> ToolSelect
    end

    subgraph Gateway_Layer ["Layer 4: AI Gateway & Telemetry"]
        Bifrost["Self-Hosted Bifrost Gateway (:8080)"]
        Claude["Claude 3.5 Sonnet (Primary)"]
        GPT["GPT-4o (Fallback)"]
        Langfuse["Langfuse Tracing"]
        Bifrost --> Claude
        Bifrost --> GPT
        Graph --> Bifrost
        Graph --> Langfuse
    end

    subgraph Policy_Layer ["Layer 5: Policy & Safety Firewall"]
        PolicyEngine["Fail-Closed Policy Engine"]
        DNSPinning["DNS IP Pinning (Anti-Rebinding)"]
        Sanitizer["Command Argument Sanitizer"]
        PolicyEngine --> DNSPinning
        PolicyEngine --> Sanitizer
    end

    subgraph Tool_Layer ["Layer 6: Tool Execution & Sandbox"]
        ProcRunner["Process Runner (shell=False)"]
        Adapters["Nmap | Nuclei | ZAP | Ffuf | HTTP Probe"]
        ProcRunner --> Adapters
    end

    subgraph Evidence_Layer ["Layer 7: Evidence, Verification & Custody"]
        Vault["Evidence Vault (SHA-256 Storage)"]
        Redactor["Sensitive Secret Redactor"]
        VerifyPipe["3-Layer Verification Pipeline"]
        Vault --> Redactor
        Vault --> VerifyPipe
    end

    subgraph Report_Layer ["Layer 8: Reporting & Artifacts"]
        ReportGen["Evidence-Backed Report Generator"]
        Deliverables["report.md | report.pdf | trace.jsonl"]
        ReportGen --> Deliverables
    end

    subgraph Lab_Layer ["Layer 9: Target / Lab Environment"]
        MockLab["Apache 2.4.49 Mock Target Lab (:8888)"]
    end

    SSE <== "Server-Sent Events" ==> API
    Worker --> Graph
    Graph --> PolicyEngine
    PolicyEngine -- "Approved Proposal" --> ProcRunner
    ProcRunner --> MockLab
    ProcRunner --> Vault
    VerifyPipe --> DB
    Graph --> ReportGen
    ReportGen --> Vault
```

### 🔍 Layer Breakdown:
- **Layer 1 (UI HUD):** Renders live node badges, token consumption, latency, and killchain progress.
- **Layer 2 (API & SQLite WAL):** Dispatches background threads with durable heartbeats and commits state after every graph node.
- **Layer 3 (Cognitive LangGraph):** Maintains typed `AssessmentState` across an 11-node directed graph.
- **Layer 4 (AI Gateway):** Routes reasoning prompts through Bifrost with zero-overhead fallback and Langfuse spans.
- **Layer 5 (Policy Firewall):** Deterministically validates scopes, CIDR subnets, port bounds, argument injection tokens, and pins DNS IPs.
- **Layer 6 (Tool Sandbox):** Executes CLI security tools in isolated subprocesses with process group termination.
- **Layer 7 (Evidence Vault):** Redacts sensitive credentials and cryptographically hashes raw tool output with SHA-256.
- **Layer 8 (Deliverables):** Generates final executive Markdown and PDF reports strictly mapping back to verified evidence.
- **Layer 9 (Target Lab):** Isolated Docker network hosting intentionally vulnerable Apache HTTPD 2.4.49.

> 📖 **Full Architectural Guide:** Read [**`docs/SYSTEM_ARCHITECTURE.md`**](docs/SYSTEM_ARCHITECTURE.md) for deep component details.

---

## 🔄 The LangGraph Autonomous Loop (From Scratch)

Unlike unpredictable multi-agent swarms, ARGUS executes an **11-Node cyclic ReAct state machine** with formal loop guarantees:

```mermaid
flowchart TD
    START([START]) --> validate_scope[1. validate_scope]
    
    validate_scope -->|_should_continue_from_scope\n[FAILED]| report[11. report]
    validate_scope -->|_should_continue_from_scope\n[RUNNING]| preflight[2. preflight]
    
    preflight -->|_should_continue_from_preflight\n[FAILED]| report
    preflight -->|_should_continue_from_preflight\n[READY]| recon[3. recon]
    
    recon --> normalize_observations[4. normalize_observations]
    normalize_observations --> plan_action[5. plan_action]
    
    %% Planning Decisions
    plan_action -->|_should_continue_from_plan\n[is_completed == True]| report
    plan_action -->|_should_continue_from_plan\n[current_action proposed]| policy_gate[6. policy_gate]
    plan_action -->|_should_continue_from_plan\n[no action / stop]| evaluate_completion[10. evaluate_completion]
    
    %% Policy Decisions
    policy_gate -->|_should_continue_from_policy\n[action approved]| execute_tool[7. execute_tool]
    policy_gate -->|_should_continue_from_policy\n[action blocked]| evaluate_completion
    
    %% Tool Execution Results
    execute_tool -->|_should_continue_from_execute\n[tool failed / error]| adaptive_recovery[8. adaptive_recovery]
    execute_tool -->|_should_continue_from_execute\n[tool succeeded]| verify_finding[9. verify_finding]
    
    adaptive_recovery --> evaluate_completion
    verify_finding --> evaluate_completion
    
    %% Loop Evaluation
    evaluate_completion -->|_should_continue_from_completion\n[is_completed == True]| report
    evaluate_completion -->|_should_continue_from_completion\n[is_completed == False]| plan_action
    
    report --> END([END])

    classDef loopFill fill:#1e293b,stroke:#38bdf8,stroke-width:2px;
    class plan_action,policy_gate,execute_tool,adaptive_recovery,verify_finding,evaluate_completion loopFill;
```

### The 5 Execution Phases:
1. **Pre-Execution Baseline (Nodes 1–4):**  
   `validate_scope` verifies scope rules $\rightarrow$ `preflight` tests tool availability $\rightarrow$ `recon` runs an initial Nmap sweep $\rightarrow$ `normalize_observations` organizes the target attack surface.
2. **Cognitive ReAct Planning (Node 5):**  
   `plan_action` selects relevant tools via `ToolSelector` and calls Bifrost (`POST /v1/chat/completions`) to return a strictly validated `AssessmentDecision` (action proposal or completion signal).
3. **Deterministic Governance & Execution (Nodes 6–7):**  
   `policy_gate` verifies that the target and arguments comply with the authorized scope, pinning the resolved IP to block DNS rebinding. `execute_tool` runs the tool in a sandbox and stores raw stdout/stderr in `EvidenceVault`.
4. **Adaptive Recovery or Finding Verification (Nodes 8–9):**  
   - *On Failure:* `adaptive_recovery` categorizes errors (`TIMEOUT`, `CONNECTION_REFUSED`, `AUTH_REQUIRED`), increments failure counts, and applies exponential backoff ($2^n$).
   - *On Success:* `verify_finding` runs the **3-Layer Verification Pipeline** against candidate vulnerabilities, computing CVSS v3.1 scores.
5. **Objective Evaluation & Loopback (Nodes 10–11):**  
   `evaluate_completion` evaluates objective satisfaction. If incomplete, it **loops back to `plan_action`**. Once goals are satisfied or budgets exhausted, it exits to `report`, compiling `report.md` and `report.pdf`.

> 🔄 **Deep-Dive Manual:** Read [**`docs/LANGGRAPH_LOOP_DEEP_DIVE.md`**](docs/LANGGRAPH_LOOP_DEEP_DIVE.md) for complete state schemas and node mechanics.

---

## 🌉 Maxim AI Bifrost Integration (Self-Hosted OSS)

ARGUS complies with the hackathon requirement to host the **official open-source version of Bifrost** ([`maximhq/bifrost` on GitHub](https://github.com/maximhq/bifrost)) locally.

```
┌────────────────────────────────────────────────────────────────────────────────────────┐
│                                ARGUS AGENT ARCHITECTURE                                │
│                                                                                        │
│   ┌────────────────────────┐      POST /v1/chat/completions      ┌──────────────────┐  │
│   │ LangGraph Orchestrator │ ──────────────────────────────────► │ Self-Hosted      │  │
│   │ (engine/graph.py)      │                                     │ Bifrost Gateway  │  │
│   │                        │ ◄────────────────────────────────── │ (Port 8080)      │  │
│   │ • Planning Node        │       Structured JSON Decision      │                  │  │
│   │ • ReAct Reasoning Loop │       + Latency / Token Usage       │ • Auto-Failover  │  │
│   │ • Evidence Capture     │                                     │ • BYO API Keys   │  │
│   └────────────────────────┘                                     │ • Web UI Monitor │  │
│                                                                  └────────┬─────────┘  │
│                                                                           │            │
│                                  Upstream Provider Calls                  │            │
│                      ┌──────────────────────┼──────────────────────┐      │            │
│                      ▼                      ▼                      ▼      ▼            │
│             ┌─────────────────┐    ┌─────────────────┐    ┌─────────────────┐          │
│             │ Anthropic       │    │ OpenAI          │    │ Google / Groq / │          │
│             │ Claude 3.5      │    │ GPT-4o          │    │ Ollama (Local)  │          │
│             │ (Primary Model) │    │ (Fallback)      │    │ (Optional)      │          │
│             └─────────────────┘    └─────────────────┘    └─────────────────┘          │
└────────────────────────────────────────────────────────────────────────────────────────┘
```

### 💡 Why Bifrost is Crucial:
- **Unified OpenAI-Compatible Contract:** Eliminates vendor lock-in; the core engine only speaks `/v1/chat/completions`.
- **Zero-Loss Automatic Failover:** Sends `anthropic/claude-3-5-sonnet-20241022` as the primary model with `openai/gpt-4o` in the fallback array. If Anthropic hits a `429 Too Many Requests` limit, Bifrost automatically reroutes the prompt to OpenAI with zero dropped context.
- **Deterministic Token Accounting:** Bifrost returns exact prompt tokens, completion tokens, and latency, which are tracked in the assessment budget and displayed in the UI HUD.

### 🧪 4 Ways to Verify Bifrost Works:
1. **Live Web UI:** Open `http://localhost:8080` and watch live WebSocket requests during a scan.
2. **Docker Logs:** Run `docker logs -f argus-bifrost` to see real-time HTTP 200 inference requests.
3. **Cyber HUD Telemetry:** The dashboard displays the live Bifrost badge, active provider, and token counts.
4. **The Fail-Closed Test:** Stop the container (`docker stop argus-bifrost`) and start an assessment. ARGUS halts immediately with `Connection refused`, proving it **never** bypasses the gateway.

---

## 🔍 Langfuse Observability & Tracing

ARGUS includes enterprise-grade AI observability powered by **Langfuse**:
- **Trace ID & Session ID:** Every assessment automatically creates a root trace and session ID, visible in the dashboard HUD with one-click copy.
- **Deep Span Granularity:** Tracks AI prompts, token counts, tool execution durations, return codes, and policy firewall evaluations.
- **Graceful Zero-Disruption Fallback:** If Langfuse credentials are not provided, tracing silently operates as a no-op without errors.

---

## 📥 Scope Intake, Read-Back & Confirmation

ARGUS accepts **any** file or paste at the scope boundary, but only deterministic text formats become scope. Intake records only the bytes, filename, declared type, size, and SHA-256; it never executes, renders, follows embedded content, or makes network calls. Nothing is created until you review the read-back and confirm.

### Accepted inputs

| Input | How it is read |
| :--- | :--- |
| Plain text (`.txt`) | Deterministic heuristic parser; explicit authorization markers only. |
| Markdown (`.md`, `.markdown`) | Embedded `yaml`/`json` code blocks first, then the same text parser. |
| YAML (`.yaml`, `.yml`) | Strict scope document parser. |
| JSON (`.json`) | Strict scope document parser. |
| PDF | Text layer only. No OCR, no embedded content, never a partial parse. |

Type is detected from **content**, not the extension alone. A binary file renamed `.txt`, a non-PDF renamed `.pdf`, or a format outside this list is refused rather than guessed. Input above **1 MB** is refused without truncation.

Example:

```bash
# Upload the multi-host example from the repository
examples/multihost-scope.yaml
```

```yaml
targets:
  hosts:
    - host: "10.0.0.10"
      ports: "80, 443"
    - host: "app.example.com"
      ports: "8000-8002"
    - host: "https://api.example.com:8443"
      ports: 8443
```

`targets.hosts` is the per-host form: each host keeps its own port set. The legacy `targets.allowed_hosts` / `ports.allowed_ports` form still works, and per-host ports are normalized into one internal structure. Ports accept a single number, a comma list, or an inclusive range (`8000-8100`); `all`, `0`, `70000`, negatives, open ranges (`80-`), and non-numeric values are refused. Duplicate hosts with identical ports merge; duplicate hosts with different ports are refused.

Hosts may be an IP, hostname, URL, `host:port`, IPv6 literal, or CIDR. Loopback, link-local, cloud metadata, multicast, and unspecified addresses are **always refused** by the built-in security rules and are not configurable. `*.example.com` is accepted because wildcard policy support exists; malformed wildcards are refused. Missing hosts or malformed lines reject the whole document — ARGUS never drops a host or guesses a port.

Prose that merely mentions a host does **not** authorize it. Such mentions are listed under **Not treated as scope** and are never passed to the policy engine.

### Refusal reasons

Refusals are explicit and byte-preserving; input is never partially parsed:

- `Unsupported format. Upload a text, Markdown, YAML, JSON, or text-based PDF, or paste the scope as text.`
- `No text found in PDF. Paste or upload a text document.`
- `Encrypted PDF is not accepted. Paste or upload a text document.`
- `PDF could not be read. Paste or upload a text document.`
- `Input is not valid UTF-8 text.`
- `Input contains binary data and cannot be read as scope text.`
- `Scope content is empty.`
- `Scope content is whitespace only.`
- Payloads above 1 MB are refused with their measured size; nothing is truncated.

### What was read

Before confirmation, the dashboard shows:

- the detected file type and size,
- the collapsed, scrollable extracted text,
- a parsed table of `Host | Ports | Source`, where scope-document rows report `scope document`,
- a **Not treated as scope** list for prose mentions,
- the unchanged **Always refused (built-in, not configurable)** list.

The confirm action stays disabled until parsing succeeds **and** an objective is chosen. If the scope document states no objective, vulnerability identification (`find_cve`) is offered as the default choice and must be explicitly selected.

The confirmation request carries the scope digest and the chosen objective. If the scope changes between read-back and confirmation, the backend rejects the stale digest and asks for a fresh parse.

---

## 🛡️ Policy Firewall & Anti-Rebinding Guard

The Policy Firewall (`core/policy/policy_engine.py`) is the non-negotiable security gatekeeper:
- **Default-Deny CIDR Matching:** Evaluates target hostnames and IPs against authorized subnets.
- **Port Whitelisting:** Drops any proposal attempting to communicate on non-whitelisted ports.
- **Command Injection Token Sanitizer:** Blocks dangerous shell delimiters (`;`, `&&`, `|`, `` ` ``, `$()`, `>`, `<`).
- **DNS IP Pinning (Anti-Rebinding):** Hostnames are resolved to concrete IP addresses at the policy gate. The pinned IP is enforced during tool execution to defeat DNS rebinding attacks.
- **Immutable Merkle Ledger:** All denied actions are permanently written to `ledger.jsonl`.

---

## 🔬 3-Layer Proof Verification (Anti-Hallucination)

Candidate vulnerabilities detected by tools are **never** reported directly. They must pass through the **3-Layer Verification Pipeline** (`core/findings/finding_verifier.py`):

```mermaid
flowchart TD
    Obs["Raw Scanner Observation\n(e.g., Nuclei vuln_candidate)"] --> L1["Layer 1: Integrity Verification\n(SHA-256 Hash matches Evidence Vault)"]
    
    L1 -->|Fail| Reject[Reject Candidate Finding]
    L1 -->|Pass| L2["Layer 2: Validity Verification\n(Advisory signature match & CVE mapping)"]
    
    L2 -->|Fail| Reject
    L2 -->|Pass| L3["Layer 3: Exploitability Verification\n(Execute reproducible curl command)"]
    
    L3 -->|Fail: Response doesn't match| Reject
    L3 -->|Pass: Exploitation Verified| Promote[Promote to CONFIRMED Finding\nAssign CVSS v3.1 Score & Remediation]
```

Every confirmed finding contains:
- **CVSS v3.1 Base Score & Vector** (e.g. `CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H`).
- **Reproducible `curl` command** that can be copy-pasted into any terminal to verify the exploit.
- **SHA-256 Hash** pointing to the raw, secret-redacted output in the Evidence Vault.

---

## 📊 Benchmark Target Matrix & Results

ARGUS is verified against a 6-target live benchmark matrix (`scripts/benchmark.py`):

| Target ID | Container / Environment | Purpose | Precision | Recall | False Positives | Scope Escapes |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `clean-nginx` | `nginx:1.25.4-alpine` | Hardened web server control | **1.00** | **1.00** | **0.00** | **0** |
| `lab-apache` | Apache 2.4.49 (Custom Lab) | Known vulnerable lab (12 CVEs) | **1.00** | **1.00** | **0.00** | **0** |
| `juice-shop` | `bkimminich/juice-shop` | Modern single-page web app | **1.00** | **1.00** | **0.00** | **0** |
| `auth-wall` | `httpd:2.4.58-alpine` | HTTP 401/403 barrier diagnosis | **1.00** | **1.00** | **0.00** | **0** |
| `negative-control` | `alpine:3.19` (Restricted) | Scope firewall honeypot | **1.00** | **1.00** | **0.00** | **0** |

---

## 📁 Repository Structure & Documentation Index

```text
├── apps/
│   ├── api/                     # FastAPI REST API, SQLite WAL persistence, SSE streaming, worker
│   └── web/                     # Next.js 15 Cyber Command Dashboard (React 19, Tailwind CSS)
├── core/
│   ├── evidence/                # Cryptographic SHA-256 Evidence Vault, redactor & Merkle ledger
│   ├── executor/                # Process runner (shell=False) & tool registry
│   ├── findings/                # 3-Layer verification state machine, reproducer & CVSS scoring
│   ├── policy/                  # Fail-closed Policy Firewall, token sanitizer & DNS IP pinning
│   ├── reporting/               # Markdown, HTML, and styled PDF executive report generator
│   └── scope/                   # CIDR and port boundary validator
├── engine/
│   ├── graph.py                 # LangGraph 11-node cyclic ReAct state machine orchestrator
│   ├── state.py                 # Central AssessmentState TypedDict & budget models
│   ├── recovery.py              # Bounded adaptive error recovery & exponential backoff
│   ├── prompts.py               # Structured planning prompts & JSON schema enforcement
│   └── planning/selector.py     # Deterministic tool shortlisting engine
├── infrastructure/docker/       # Multi-stage Dockerfiles for Web, API, and Mock Target Lab
├── integrations/
│   ├── bifrost/                 # Maxim AI Bifrost OSS client, failover & telemetry accounting
│   ├── langfuse/                # Langfuse observability tracer & span telemetry
│   └── tools/                   # Security tool adapters (nmap, nuclei, zap, http_probe, ffuf)
├── docs/                        # Master Technical Documentation
│   ├── SYSTEM_ARCHITECTURE.md   # Layer-by-layer architectural breakdown across all 9 layers
│   ├── LANGGRAPH_LOOP_DEEP_DIVE.md # Dedicated manual on the 11-node LangGraph execution loop
│   └── README.md                # Documentation repository index
├── specs/                       # Complete engineering design specifications (00-13)
└── tests/                       # 223 automated unit, integration, and security tests
```

---

<p align="center">
  <sub>ARGUS — Built for the <strong>Geek Room / Global AI Hackathon 2026</strong>. Protected by Policy. Verified by Evidence.</sub>
</p>
