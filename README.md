# Relay 2.0

A **zero-dependency**, single-folder local agentic AI workspace built purely on Python's standard library — featuring a dark frosted-glass UI for **desktop & PIN-protected mobile browsers**, multi-provider model switching, live token & shell streaming, workspace tools, diffs & undo, embedded terminal, test runner, and two-way voice.

## Architecture

```mermaid
flowchart LR
  UI["Single-file Frosted-Glass UI (PC & Mobile)"]
  SRV["app.py (Python stdlib HTTP + SSE)"]
  SCH["scheduler.py (Background Cron/Interval)"]
  TLS["tools.py (Files, Shell, Web, Office, Git, Undo)"]
  LLM["Gemini / NVIDIA NIM / OpenAI / Ollama"]
  WS["workspace/ (RELAY.md, skills/, uploads/)"]

  UI <-->|"REST + SSE Streaming"| SRV
  SRV <--> TLS
  SRV <--> LLM
  SCH --> SRV
  TLS <--> WS
```

## Features

| Category | Capabilities |
| :--- | :--- |
| **Multi-Provider AI** | **Gemini API** (`gemini-3.5-flash-lite`), **NVIDIA NIM** (`nvidia/nemotron-3.5-lightning-30b-a3b`), and any **OpenAI-compatible / Ollama** endpoint — separate saved API keys |
| **Real-Time UX** | Token-by-token SSE streaming (Gemini + NVIDIA/OpenAI), pulsing caret, collapsible **`Thinking`** card, live shimmer **Focus Bar**, **`Stop`** cancellation, live line-by-line shell stdout |
| **IDE Workspace** | Markdown renderer with code copy buttons & tables, IDE-style tool cards, red/green **unified diffs** + one-click **Undo**, in-app file editor, inline image/PDF/HTML preview, **Live File Watcher** |
| **Built-In Tools** | `list_directory`, `read_file`, `write_file`, `edit_file`, `delete_file`, `run_command`, `web_search` (Brave/Tavily/Serper + Gemini grounding + 6 keyless fallbacks), `fetch_url` |
| **Developer Tabs** | **Tests** (auto-discover & run `test_*.py` + one-click **`Fix Failures`**), **Term** (direct workspace shell, 0 AI tokens), **Git** (`Init`, `Status`, colored `Diff`, `Commit`), **Log** (live backend console) |
| **Automation & Memory** | **`RELAY.md`** workspace memory, built-in & custom **`/skills`**, recurring **`Auto` scheduler**, **`Team` mode** (`Planner → Builder → Verifier`) |
| **Sessions & Uploads** | Fresh **New Chat** on refresh/restart with full history in **`Chats`**, export as **`.md` / `.html`**, drag-and-drop & `Ctrl+V` screenshot paste, multimodal images/PDFs + stdlib `.docx`/`.xlsx`/`.pptx` parsing |
| **Mobile & Security** | Responsive bottom-tab mobile UI, **PIN-protected LAN mode**, Host/Origin CSRF checks, SSRF blocking, workspace path containment, loopback-only key/config editing, optional command approval & TLS (`cert.pem` + `key.pem`) |

## Quick Start

Requires **Python 3.10+** — zero `pip install` needed.

```powershell
python app.py
```

Or double-click **`start.bat`** on Windows.

- **PC**: `http://127.0.0.1:8765`
- **Phone (same Wi-Fi)**: URL and 6-digit **Access PIN** shown in **Settings** on PC

## Configuration

Copy `config.example.json` to `config.json` (or configure directly via **Settings** inside the UI):
- **Gemini API key**: `https://aistudio.google.com/apikey` (or `GEMINI_API_KEY`)
- **NVIDIA NIM key**: `https://build.nvidia.com/` (or `NVIDIA_API_KEY`)
- **Optional Search API key**: Brave Search, Tavily, or Serper
- Never commit `config.json`, `sessions/`, `usage.json`, `schedules.json`, or `workspace/` — all are excluded by `.gitignore`.

## Running Tests

```powershell
python -m unittest discover -s tests -v
```

## License

MIT License — see [LICENSE](LICENSE).
