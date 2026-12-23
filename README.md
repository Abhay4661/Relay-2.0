# Relay 2.0 — Automotive V&V Edition

[![Relay 2.0 Tests](https://github.com/Abhay4661/Relay-2.0/actions/workflows/tests.yml/badge.svg)](https://github.com/Abhay4661/Relay-2.0/actions/workflows/tests.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

A **zero-dependency local Python agentic AI workspace** (`stdlib` + single-file frosted-glass UI for PC & mobile) designed for fast, transparent coding, research, and **Automotive V&V** workflows (UDS ISO 14229, CAN/CAN-FD, CAPL, HIL log analysis, ASPICE).

---

## Agentic Architecture

```mermaid
flowchart TD
    A["Receive User Input<br/>(Text, Voice, Image, PDF, Office Docs)"] --> B{"Check Semantic Cache<br/>(cache.json · cosine sim)"}
    B -->|Cache Hit · 0 tokens| G["Enforce Output Guardrails<br/>(Secret scan, JSON & file check)"]
    B -->|Cache Miss| C["Retrieve Memory & RAG<br/>(RELAY.md hierarchy · Workspace & Sessions)"]
    C --> D["Route Model Complexity<br/>(Fast: Gemini Flash Lite ↔ Reasoning: NVIDIA Nemotron)"]
    D --> E["Agentic Execution Loop<br/>(Unlimited steps · Direct / Team / Parallel · /compact · Steering)"]
    E --> F{"Need External Action?"}
    F -->|Action Required| T["Sandboxed Tools & Governance<br/>(permissions.json · hooks.json · plugins.json · MCP stdio)"]
    T -->|Observations + Retry/Fallback| E
    F -->|Complete| G
    G --> H{"Passes Verification?"}
    H -->|Failed · 1 self-correction pass| E
    H -->|Verified| I["Deliver Grounded Response<br/>(Live SSE Markdown, Diffs, Undo & Telemetry)"]
```

---

## Core Modules

| Module | Purpose |
|---|---|
| `app.py` | Multi-threaded HTTP/SSE server, Gemini / NVIDIA NIM / OpenAI-compatible streaming, retry + auto fallback, Team & Parallel subagents, session persistence, PIN-protected LAN mode |
| `orchestration.py` | Instruction hierarchy (`RELAY.md`), layered `permissions.json` (`deny > ask > allow`), lifecycle `hooks.json` (`post_write` auto `py_compile`), custom CLI/HTTP `plugins.json`, `/compact` compaction, persistent Task Memory |
| `pipeline.py` | Semantic cache (`cache.json`), local RAG & episodic session search, complexity router, output guardrails + self-correction gate, minimal MCP stdio JSON-RPC 2.0 client |
| `tools.py` | Workspace-locked file tools, unified diffs & Undo snapshots, live PowerShell/shell streaming, multi-API web search (Brave/Tavily/Serper → Gemini grounding → 6 keyless fallbacks), SSRF-guarded `fetch_url`, Office parser, Git helpers |
| `vv_tools.py` | Automotive V&V Lab: UDS (ISO 14229) hex decoder, CAN Intel/Motorola signal calculator, ASC/TRC/CSV log analyzer |
| `scheduler.py` | Recurring cron-style interval & daily task scheduler |
| `static/index.html` | Single-file responsive frosted-glass UI (PC & mobile) with 4 themes, `Ctrl+K` command palette, `@file` mentions, V&V lab, Tests runner, Direct Terminal, Orch console, and two-way voice |

---

## Quick Start

```powershell
# 1. Copy example config (never commit config.json!)
copy config.example.json config.json

# 2. Launch (opens on http://127.0.0.1:8765)
python app.py
```

Open **Settings** to paste your free Gemini API key or NVIDIA NIM key (`nvapi-...`), or point OpenAI-compatible mode at local Ollama (`http://localhost:11434/v1`).

## Run Tests

```powershell
python -m py_compile app.py tools.py scheduler.py vv_tools.py orchestration.py pipeline.py
python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
