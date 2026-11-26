# ARGUS Technical Documentation

Welcome to the ARGUS technical documentation repository. This directory houses the comprehensive architecture specifications, deep-dive workflow manuals, and operational mechanics for the ARGUS Autonomous Penetration Testing Platform.

---

## 📚 Core Documentation Index

| Document | Description | Focus Areas |
| :--- | :--- | :--- |
| **[System Architecture (Layer-by-Layer)](./SYSTEM_ARCHITECTURE.md)** | End-to-end architectural breakdown of the complete platform across all 9 operational layers. | UI HUD, FastAPI Gateway, LangGraph Core, Bifrost AI Gateway, Zero-Trust Policy Engine, Tool Sandbox, Evidence Vault, and Target Lab. |
| **[LangGraph Loop Deep Dive](./LANGGRAPH_LOOP_DEEP_DIVE.md)** | Dedicated, node-by-node technical manual on the autonomous LangGraph execution loop written from scratch. | 11 Graph nodes, 5 conditional edges, ReAct planning mechanics, state schema mutations, adaptive error recovery, and proof verification. |

---

## 🗺️ High-Level System Map

```
┌────────────────────────────────────────────────────────────────────────┐
│                        ARGUS ARCHITECTURAL MAP                         │
├────────────────────────────────────────────────────────────────────────┤
│ Layer 1: Next.js 15 Cyber Command Dashboard (SSE Real-Time Telemetry) │
│                                   │                                    │
│ Layer 2: FastAPI REST & SSE Gateway (SQLite WAL + Durable Workers)     │
│                                   │                                    │
│ Layer 3: LangGraph 11-Node Stateful Execution Machine                  │
│                                   │                                    │
│ Layer 4: Self-Hosted Maxim AI Bifrost Gateway (:8080) + Langfuse       │
│                                   │                                    │
│ Layer 5: Fail-Closed Zero-Trust Policy Engine & DNS Pinning Firewall   │
│                                   │                                    │
│ Layer 6: Isolated Tool Execution (Nmap, Nuclei, ZAP, Ffuf, HTTP)       │
│                                   │                                    │
│ Layer 7: SHA-256 Cryptographic Evidence Vault & 3-Layer Verification   │
│                                   │                                    │
│ Layer 8: Evidence-Backed Deliverable Reporting (Markdown & PDF)        │
│                                   │                                    │
│ Layer 9: Mock Target Lab (Apache 2.4.49 CVE-2021-41773 & 12 Flaws)    │
└────────────────────────────────────────────────────────────────────────┘
```

---

## ⚡ Quick References

- **System Architecture:** [`SYSTEM_ARCHITECTURE.md`](./SYSTEM_ARCHITECTURE.md)
- **LangGraph Loop Engine:** [`LANGGRAPH_LOOP_DEEP_DIVE.md`](./LANGGRAPH_LOOP_DEEP_DIVE.md)
- **Implementation Specs:** [`../specs/`](../specs/README.md)
- **Target Lab Vulnerabilities:** [`../infrastructure/docker/lab/KNOWN_VULNERABILITIES.md`](../infrastructure/docker/lab/KNOWN_VULNERABILITIES.md)

