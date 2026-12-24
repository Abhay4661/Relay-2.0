"""Standalone local + mobile LAN web app for Relay 2.0.

Uses only the Python standard library (zero pip installs required).
Features:
  - Gemini REST API (token-by-token streaming + default gemini-3.5-flash-lite) & OpenAI-compatible / Ollama
  - Live token & daily usage counter (usage.json + /api/usage)
  - Optional dedicated search API keys (Brave / Tavily / Serper) + Gemini grounding + 6 keyless fallbacks
  - Persistent multi-device chat sessions (sessions/*.json)
  - Workspace memory (workspace/RELAY.md) & reusable Skills (workspace/skills/*.md + /slash macros)
  - Scheduled tasks / recurring automations (scheduler.py + schedules.json)
  - Role-based Team mode (Planner -> Builder -> Verifier)
  - File upload (/api/upload), multimodal images/PDFs, Office (.docx/.xlsx/.pptx) parsing
  - Visual raw preview (/api/file/raw), in-app editor, diffs, undo, delete, download
  - Git controls (/api/git/status, /api/git/diff, /api/git/init, /api/git/commit)
  - PIN-protected mobile LAN mode + optional TLS (cert.pem + key.pem)
"""

from __future__ import annotations

import base64
from concurrent.futures import ThreadPoolExecutor, as_completed
import ipaddress
import json
import mimetypes
import os
import platform
import secrets
import shutil
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable

from scheduler import TaskScheduler
from orchestration import (
    compact_histories,
    custom_tool_specs,
    estimate_history_chars,
    evaluate_permission,
    execute_custom_tool,
    format_tasks_prompt,
    load_hooks,
    load_instruction_hierarchy,
    load_permissions,
    load_plugins,
    normalize_tasks,
    run_hooks,
    save_json as save_orch_json,
)
from vv_tools import analyze_log_file, decode_can_signal, decode_uds
from pipeline import (
    SemanticCache,
    format_rag_prompt,
    load_mcp_servers,
    mcp_call_stdio,
    retrieve_rag_context,
    route_model_config,
    verify_output,
)
from tools import (
    apply_undo,
    execute_tool,
    extract_office_text,
    gemini_tool_declarations,
    git_run,
    make_unified_diff,
    openai_tool_declarations,
    record_undo_snapshot,
    requires_confirmation,
    resolve_path,
)

BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"
CONFIG_PATH = BASE_DIR / "config.json"
USAGE_PATH = BASE_DIR / "usage.json"
SCHEDULES_PATH = BASE_DIR / "schedules.json"
PERMISSIONS_PATH = BASE_DIR / "permissions.json"
HOOKS_PATH = BASE_DIR / "hooks.json"
PLUGINS_PATH = BASE_DIR / "plugins.json"
CACHE_PATH = BASE_DIR / "cache.json"
MCP_PATH = BASE_DIR / "mcp_servers.json"
SEMANTIC_CACHE = SemanticCache(CACHE_PATH)
SESSIONS_DIR = BASE_DIR / "sessions"
ACTIVE_SESSION_FILE = SESSIONS_DIR / "_active.txt"
DEFAULT_WORKSPACE = BASE_DIR / "workspace"
CERT_PATH = BASE_DIR / "cert.pem"
KEY_PATH = BASE_DIR / "key.pem"

DEFAULT_SYSTEM_PROMPT = (
    "You are Relay 2.0, a direct execution AI agent. "
    "Follow the user's instructions strictly and literally as given. "
    "Use available tools (files, shell commands, web_search, fetch_url) to complete tasks end to end inside the workspace. "
    "On Windows, run PowerShell commands (avoid bash-only commands like cat -n, sed, or && chaining). "
    "Do not give unsolicited suggestions, recommendations, opinions, or pros and cons about whether anything is good or bad. "
    "Report only the completed result or a factual blocker if something cannot be executed."
)

BUILTIN_SKILLS: list[dict[str, str]] = [
    {
        "name": "summarize",
        "description": "Summarize a file, PDF, or URL into concise bullets.",
        "prompt": "Read the specified file or URL and summarize the key points into concise bullet points with zero fluff.",
        "builtin": "true",
    },
    {
        "name": "debug",
        "description": "Inspect errors, find root cause, patch, and re-test.",
        "prompt": "Reproduce the error by running the relevant command or tests, inspect the traceback, patch the root cause cleanly, and re-run verification until it passes.",
        "builtin": "true",
    },
    {
        "name": "test",
        "description": "Write and run unit tests for the target script.",
        "prompt": "Create thorough unit tests for the target code, run them in the shell, fix any failures, and report the passing test output.",
        "builtin": "true",
    },
    {
        "name": "research",
        "description": "Search live sources and write a brief markdown report.",
        "prompt": "Use web_search (and fetch_url when useful) to gather current facts on the topic, verify key claims across sources, and save a concise report with source links.",
        "builtin": "true",
    },
    {
        "name": "review",
        "description": "Audit code for bugs, security issues, and edge cases.",
        "prompt": "Read the target file(s) and report concrete bugs, edge cases, or security issues with exact line references. Do not make edits unless asked.",
        "builtin": "true",
    },
    {
        "name": "testcase",
        "description": "Generate ASPICE / ISO 26262 test cases for DOORS / HIL.",
        "prompt": "Convert the requirement or feature into structured ASPICE/ISO 26262 test cases in Markdown table format with: Test ID, Requirement ID, ASIL, Preconditions, Test Steps, Expected Result, Postconditions, and Pass/Fail Criteria. Include nominal, boundary, fault/transient, and diagnostic cases.",
        "builtin": "true",
    },
    {
        "name": "capl",
        "description": "Write Vector CAPL test scripts for CANoe / CANalyzer HIL.",
        "prompt": "Write clean, production-ready Vector CAPL script code (variables, on start/timer/message or testcase/testStepPass/testStepFail blocks, ISO-TP/UDS diagRequest if applicable) for CAN/CAN-FD HIL automation. Save to a .can file in workspace when asked.",
        "builtin": "true",
    },
    {
        "name": "uds",
        "description": "Build or decode UDS (ISO 14229) & ISO-TP diagnostics.",
        "prompt": "Decode or construct exact UDS (ISO 14229) request/positive/negative response hex frames with Service ID, Sub-function, DID, NRC meanings, timing (P2/P2*), and ISO-TP framing (SF/FF/CF/FC).",
        "builtin": "true",
    },
    {
        "name": "jira",
        "description": "Turn a failing HIL/bench log into a JIRA defect ticket.",
        "prompt": "Draft a crisp JIRA bug report with: Summary, Severity/Priority, Domain/ECU, HIL Bench/SW Version, Preconditions, Steps to Reproduce, Expected Result, Actual Result, Attached Log Evidence, and Initial Root Cause Hypothesis.",
        "builtin": "true",
    },
    {
        "name": "dvp",
        "description": "Generate DVP & requirement traceability matrix (CSV/MD).",
        "prompt": "Create a Design Verification Plan (DVP) and Requirement Traceability Matrix linking Req ID -> Test ID -> Test Level (MIL/SIL/HIL/Bench/Vehicle) -> Acceptance Criteria -> Evidence -> Status.",
        "builtin": "true",
    },
    {
        "name": "opl",
        "description": "Extract Open Point List (OPL) gaps from spec documents.",
        "prompt": "Review the specified requirement/spec document and produce an Open Point List (OPL) table highlighting ambiguities, missing boundary/fault tolerances, conflicting statements, and untestable requirements.",
        "builtin": "true",
    },
]

DEFAULT_CONFIG: dict[str, Any] = {
    "provider": "gemini",
    "model": "gemini-3.5-flash-lite",
    "base_url": "https://api.openai.com/v1",
    "api_key": "",
    "nvidia_api_key": "",
    "search_provider": "auto",
    "search_api_key": "",
    "workspace": str(DEFAULT_WORKSPACE),
    "confirm_commands": False,
    "lock_to_workspace": True,
    "max_steps": 0,
    "system_prompt": DEFAULT_SYSTEM_PROMPT,
    "lan_mode": True,
    "access_pin": "",
}

HOST = "127.0.0.1"
PORT = int(os.environ.get("EXECUTOR_PORT", "8765"))

_LOCK = threading.RLock()
_CHAT_LOCK = threading.Lock()
_CANCEL_EVENT = threading.Event()
_STEER_QUEUE: list[str] = []
_STEER_LOCK = threading.Lock()
_BACKEND_LOGS: list[dict[str, str]] = []
_LOG_LOCK = threading.Lock()


def backend_log(level: str, message: str) -> None:
    entry = {"ts": datetime.now().strftime("%H:%M:%S"), "level": level, "msg": str(message)[:500]}
    with _LOG_LOCK:
        _BACKEND_LOGS.append(entry)
        if len(_BACKEND_LOGS) > 250:
            del _BACKEND_LOGS[:-250]


def _now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _today_key() -> str:
    return datetime.now().strftime("%Y-%m-%d")


def _generate_pin() -> str:
    return f"{secrets.randbelow(900000) + 100000}"


def get_lan_ip() -> str:
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("10.255.255.255", 1))
            return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"


def load_config() -> dict[str, Any]:
    cfg = dict(DEFAULT_CONFIG)
    dirty = False
    if CONFIG_PATH.is_file():
        try:
            saved = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
            if isinstance(saved, dict):
                for key in DEFAULT_CONFIG:
                    if key in saved and saved[key] is not None:
                        cfg[key] = saved[key]
        except (OSError, json.JSONDecodeError):
            pass
    if not str(cfg.get("access_pin") or "").strip():
        cfg["access_pin"] = _generate_pin()
        dirty = True
    Path(cfg["workspace"]).mkdir(parents=True, exist_ok=True)
    SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
    if dirty:
        save_config(cfg)
    return cfg


def save_config(cfg: dict[str, Any]) -> None:
    persisted = {key: cfg.get(key, DEFAULT_CONFIG[key]) for key in DEFAULT_CONFIG}
    CONFIG_PATH.write_text(json.dumps(persisted, indent=2), encoding="utf-8")


def effective_api_key(cfg: dict[str, Any]) -> str:
    provider = cfg.get("provider")
    if provider == "nvidia":
        nk = str(cfg.get("nvidia_api_key") or "").strip()
        if nk:
            return nk
        return (os.environ.get("NVIDIA_API_KEY") or os.environ.get("NGC_API_KEY") or "").strip()
    key = str(cfg.get("api_key") or "").strip()
    if key:
        return key
    if provider == "gemini":
        return (os.environ.get("GEMINI_API_KEY") or os.environ.get("GOOGLE_API_KEY") or "").strip()
    return (os.environ.get("OPENAI_API_KEY") or "").strip()


def read_workspace_memory(cfg: dict[str, Any]) -> str:
    ws = Path(cfg["workspace"]).resolve()
    mem_file = ws / "RELAY.md"
    if mem_file.is_file():
        try:
            return mem_file.read_text(encoding="utf-8", errors="replace").strip()[:8000]
        except OSError:
            return ""
    return ""


def _skills_dir(cfg: dict[str, Any]) -> Path:
    d = Path(cfg["workspace"]).resolve() / "skills"
    d.mkdir(parents=True, exist_ok=True)
    return d


def list_skills(cfg: dict[str, Any]) -> list[dict[str, str]]:
    items = [dict(s) for s in BUILTIN_SKILLS]
    sdir = _skills_dir(cfg)
    for p in sorted(sdir.glob("*.md")):
        try:
            content = p.read_text(encoding="utf-8", errors="replace").strip()
            first_line = content.splitlines()[0].lstrip("# ").strip() if content else p.stem
            items.append(
                {
                    "name": p.stem.lower().replace(" ", "-"),
                    "description": first_line[:90] or "Custom skill",
                    "prompt": content[:4000],
                    "builtin": "false",
                }
            )
        except OSError:
            continue
    return items


def save_skill(cfg: dict[str, Any], name: str, content: str) -> dict[str, str]:
    clean = "".join(ch for ch in name.strip().lower().replace(" ", "-") if ch.isalnum() or ch in {"-", "_"})
    if not clean:
        raise ValueError("Invalid skill name.")
    path = _skills_dir(cfg) / f"{clean}.md"
    path.write_text(content.strip(), encoding="utf-8")
    return {"name": clean, "path": f"skills/{clean}.md"}


def delete_skill(cfg: dict[str, Any], name: str) -> None:
    clean = "".join(ch for ch in name.strip().lower() if ch.isalnum() or ch in {"-", "_"})
    p = _skills_dir(cfg) / f"{clean}.md"
    if p.is_file():
        p.unlink()


def expand_slash_skill(cfg: dict[str, Any], message: str) -> str:
    txt = message.strip()
    if not txt.startswith("/"):
        return message
    parts = txt.split(None, 1)
    cmd = parts[0][1:].lower()
    rest = parts[1].strip() if len(parts) > 1 else ""
    for sk in list_skills(cfg):
        if sk["name"] == cmd:
            return f"[Skill: /{cmd}]\n{sk['prompt']}\n\nTask: {rest or 'Apply to the current workspace context.'}"
    return message


def _all_gemini_tools() -> list[dict[str, Any]]:
    base = gemini_tool_declarations()
    extras = custom_tool_specs(load_plugins(PLUGINS_PATH))
    if not extras:
        return base
    decls = list(base[0]["function_declarations"])
    for sp in extras:
        decls.append({
            "name": sp["name"],
            "description": sp["description"],
            "parameters": sp["parameters"],
        })
    return [{"function_declarations": decls}]


def _all_openai_tools() -> list[dict[str, Any]]:
    base = list(openai_tool_declarations())
    for sp in custom_tool_specs(load_plugins(PLUGINS_PATH)):
        base.append({
            "type": "function",
            "function": {
                "name": sp["name"],
                "description": sp["description"],
                "parameters": sp["parameters"],
            },
        })
    return base


def effective_system_prompt(
    cfg: dict[str, Any],
    extra_role: str = "",
    rel_paths: list[str] | None = None,
    tasks: list[dict[str, str]] | None = None,
) -> str:
    base = str(cfg.get("system_prompt") or "").strip()
    ws = Path(cfg["workspace"]).resolve()
    hierarchy = load_instruction_hierarchy(BASE_DIR, ws, rel_paths=rel_paths)
    chunks = [base] if base else []
    if hierarchy:
        chunks.append(f"# Instruction Hierarchy (RELAY.md)\n{hierarchy}")
    task_txt = format_tasks_prompt(tasks or [])
    if task_txt:
        chunks.append(task_txt)
    if extra_role:
        chunks.append(f"# Active Role Instructions\n{extra_role}")
    return "\n\n".join(chunks).strip()


def _tls_enabled() -> bool:
    return CERT_PATH.is_file() and KEY_PATH.is_file()


def public_config(cfg: dict[str, Any], is_loopback: bool = True) -> dict[str, Any]:
    key = effective_api_key(cfg)
    provider = cfg.get("provider")
    saved_key_present = bool(str(cfg.get("nvidia_api_key") if provider == "nvidia" else cfg.get("api_key") or "").strip())
    lan_ip = get_lan_ip()
    scheme = "https" if _tls_enabled() else "http"
    data: dict[str, Any] = {
        "provider": cfg["provider"],
        "model": cfg["model"],
        "base_url": cfg["base_url"],
        "has_api_key": bool(key),
        "has_nvidia_api_key": bool(str(cfg.get("nvidia_api_key") or "").strip() or os.environ.get("NVIDIA_API_KEY") or os.environ.get("NGC_API_KEY")),
        "api_key_source": (
            "saved"
            if saved_key_present
            else ("env" if key else "none")
        ),
        "search_provider": cfg.get("search_provider") or "auto",
        "has_search_api_key": bool(str(cfg.get("search_api_key") or "").strip()),
        "workspace": cfg["workspace"],
        "confirm_commands": bool(cfg["confirm_commands"]),
        "lock_to_workspace": bool(cfg["lock_to_workspace"]),
        "max_steps": int(cfg["max_steps"]),
        "system_prompt": cfg["system_prompt"],
        "lan_mode": bool(cfg.get("lan_mode", True)),
        "tls_enabled": _tls_enabled(),
        "is_loopback": is_loopback,
    }
    if is_loopback:
        data["lan_url"] = f"{scheme}://{lan_ip}:{PORT}"
        data["access_pin"] = str(cfg.get("access_pin") or "")
    return data


def _workspace_version(ws: Path) -> str:
    import hashlib
    h = hashlib.sha1()
    ws = ws.resolve()
    ws.mkdir(parents=True, exist_ok=True)
    count = 0
    for p in sorted(ws.rglob("*")):
        try:
            rel = p.relative_to(ws)
        except ValueError:
            continue
        if any(part in {".git", "__pycache__", "node_modules"} for part in rel.parts):
            continue
        try:
            st = p.stat()
            h.update(f"{rel.as_posix()}|{int(st.st_mtime_ns)}|{st.st_size}\n".encode("utf-8"))
        except OSError:
            continue
        count += 1
        if count >= 400:
            break
    return h.hexdigest()[:16]


def _discover_tests(ws: Path) -> list[str]:
    ws = ws.resolve()
    found: list[str] = []
    for p in sorted(ws.rglob("*.py")):
        try:
            rel = p.relative_to(ws)
        except ValueError:
            continue
        if any(part in {".git", "__pycache__", "node_modules"} for part in rel.parts):
            continue
        if p.name.startswith("test_") or p.name.endswith("_test.py"):
            found.append(rel.as_posix())
    return found[:60]


def _run_test_file(ws: Path, rel_path: str) -> dict[str, Any]:
    target = resolve_path(ws, rel_path, True)
    if not target.is_file():
        return {"file": rel_path, "ok": False, "duration_ms": 0, "summary": "File not found", "output": ""}
    t0 = time.monotonic()
    try:
        src = target.read_text(encoding="utf-8", errors="replace")
        use_pytest = ("TestCase" not in src) and ("pytest" in src or "\ndef test_" in src or src.startswith("def test_"))
        cmd = [sys.executable, "-m", "pytest", target.name, "-v"] if use_pytest else [sys.executable, "-m", "unittest", target.name]
        proc = subprocess.run(
            cmd,
            cwd=str(target.parent),
            capture_output=True,
            text=True,
            timeout=60,
            env=os.environ.copy(),
        )
        # Fallback to unittest if pytest is not installed
        if use_pytest and proc.returncode != 0 and "No module named pytest" in (proc.stderr or ""):
            proc = subprocess.run(
                [sys.executable, "-m", "unittest", target.name],
                cwd=str(target.parent),
                capture_output=True,
                text=True,
                timeout=60,
                env=os.environ.copy(),
            )
        dur = int((time.monotonic() - t0) * 1000)
        out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
        summary_line = next((ln.strip() for ln in reversed(out.splitlines()) if ln.strip()), "Done")
        return {
            "file": rel_path,
            "ok": proc.returncode == 0,
            "exit_code": proc.returncode,
            "duration_ms": dur,
            "summary": summary_line[:160],
            "output": out[:12000],
        }
    except subprocess.TimeoutExpired:
        return {"file": rel_path, "ok": False, "duration_ms": 60000, "summary": "Timed out (60s)", "output": "Test execution timed out after 60 seconds."}
    except Exception as exc:  # noqa: BLE001
        return {"file": rel_path, "ok": False, "duration_ms": int((time.monotonic() - t0) * 1000), "summary": str(exc), "output": str(exc)}


def _export_session_md(data: dict[str, Any]) -> str:
    lines = [
        f"# {data.get('title') or 'Relay 2.0 Session'}",
        "",
        f"- **Session ID**: `{data.get('id', '')}`",
        f"- **Updated**: `{data.get('updated_at', '')}`",
        f"- **Tokens**: `{data.get('session_tokens', 0)}`",
        "",
        "---",
        "",
    ]
    for item in data.get("ui_log") or []:
        t = item.get("type")
        if t == "user":
            lines += ["## User", "", str(item.get("text") or ""), ""]
        elif t == "agent":
            lines += ["## Relay 2.0", "", str(item.get("text") or ""), ""]
        elif t == "thought":
            lines += ["<details><summary>Thought</summary>", "", str(item.get("text") or ""), "", "</details>", ""]
        elif t == "stage":
            lines += [f"### Team · {item.get('role', '')}", "", str(item.get("text") or ""), ""]
        elif t == "tool":
            ev = item.get("event") or {}
            res = ev.get("result") or {}
            lines += [
                f"**Tool:** `{ev.get('tool', '')}` — `{'OK' if res.get('ok', True) else 'ERR'}`",
                "",
                "```json",
                json.dumps(ev.get("args") or {}, indent=2),
                "```",
            ]
            if res.get("diff"):
                lines += ["```diff", str(res["diff"]), "```"]
            lines.append("")
    return "\n".join(lines)


def _export_session_html(data: dict[str, Any]) -> str:
    import html as _html
    title = _html.escape(str(data.get("title") or "Relay 2.0 Session"))
    blocks = []
    for item in data.get("ui_log") or []:
        t = item.get("type")
        if t == "user":
            blocks.append(f'<div class="msg user"><div class="lbl">User</div><pre>{_html.escape(str(item.get("text") or ""))}</pre></div>')
        elif t == "agent":
            blocks.append(f'<div class="msg agent"><div class="lbl">Relay 2.0</div><pre>{_html.escape(str(item.get("text") or ""))}</pre></div>')
        elif t == "thought":
            blocks.append(f'<details class="card"><summary>Thought</summary><pre>{_html.escape(str(item.get("text") or ""))}</pre></details>')
        elif t == "stage":
            blocks.append(f'<div class="card stage"><div class="lbl">Team · {_html.escape(str(item.get("role") or ""))}</div><pre>{_html.escape(str(item.get("text") or ""))}</pre></div>')
        elif t == "tool":
            ev = item.get("event") or {}
            res = ev.get("result") or {}
            st = "OK" if res.get("ok", True) else "ERR"
            body = json.dumps(ev.get("args") or {}, indent=2)
            if res.get("diff"):
                body += "\n\n" + str(res["diff"])
            elif res.get("stdout"):
                body += "\n\n" + str(res["stdout"])
            blocks.append(f'<details class="card"><summary>{_html.escape(str(ev.get("tool") or ""))} · {st}</summary><pre>{_html.escape(body)}</pre></details>')
    body_html = "\n".join(blocks)
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="UTF-8"><title>{title}</title>
<style>body{{background:#06080f;color:#eef2ff;font-family:system-ui,sans-serif;max-width:860px;margin:0 auto;padding:28px;line-height:1.55}}
h1{{color:#7aa2ff;margin-bottom:4px}}.meta{{color:#8b98b8;font-size:13px;margin-bottom:24px}}
.msg,.card{{background:rgba(20,27,42,0.82);border:1px solid rgba(196,214,255,0.16);border-radius:12px;padding:12px 15px;margin-bottom:12px}}
.msg.user{{border-color:rgba(122,162,255,0.38)}}.lbl{{font-size:11px;text-transform:uppercase;color:#93a1c2;margin-bottom:6px;font-weight:600}}
pre{{white-space:pre-wrap;word-break:break-word;font-family:ui-monospace,Consolas,monospace;font-size:12.5px;margin:0}}
summary{{cursor:pointer;color:#a78bfa;font-size:12.5px;font-weight:600}}</style></head>
<body><h1>{title}</h1><div class="meta">Session: {_html.escape(str(data.get('id') or ''))} · Updated: {_html.escape(str(data.get('updated_at') or ''))} · Tokens: {int(data.get('session_tokens') or 0)}</div>{body_html}</body></html>"""


def _execute_tool_live(
    name: str,
    args: dict[str, Any],
    workspace: Path,
    lock_to_workspace: bool,
    context: dict[str, Any] | None,
    emit: Callable[[dict[str, Any]], None] | None,
) -> dict[str, Any]:
    """Execute a tool (or plugin), running pre_tool / post_write hooks and streaming shell output."""
    hooks_cfg = load_hooks(HOOKS_PATH)
    rel_path = str(args.get("path") or "")
    pre_results = run_hooks("pre_tool", hooks_cfg, workspace, {"tool": name, "path": rel_path})
    failed_pre = [h for h in pre_results if not h["ok"]]
    if failed_pre:
        return {"ok": False, "error": f"Blocked by pre_tool hook '{failed_pre[0]['name']}': {failed_pre[0]['output']}", "hooks": pre_results}

    if name.startswith("plugin_"):
        plug_res = execute_custom_tool(name, args, load_plugins(PLUGINS_PATH), workspace)
        if plug_res is not None:
            return plug_res

    if name != "run_command" or emit is None:
        res = execute_tool(name, args, workspace, lock_to_workspace, context=context)
        if res.get("ok", True) and name in ("write_file", "edit_file"):
            post = run_hooks("post_write", hooks_cfg, workspace, {"tool": name, "path": rel_path})
            if post:
                res["hooks"] = post
                for h in post:
                    backend_log("TOOL" if h["ok"] else "ERR", f"hook:{h['name']} ({rel_path}) -> {'OK' if h['ok'] else h['output'][:100]}")
        return res

    command = str(args.get("command") or "").strip()
    if not command:
        return {"ok": False, "error": "command cannot be empty"}
    timeout = max(1, min(300, int(args.get("timeout") or 60)))
    workspace.mkdir(parents=True, exist_ok=True)
    shell_cmd = ["powershell", "-NoProfile", "-Command", command] if platform.system() == "Windows" else ["/bin/sh", "-c", command]
    lines: list[str] = []
    start = time.monotonic()
    try:
        proc = subprocess.Popen(
            shell_cmd,
            cwd=str(workspace.resolve()),
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            bufsize=1,
            env=os.environ.copy(),
        )
        assert proc.stdout is not None
        for raw_line in proc.stdout:
            if _CANCEL_EVENT.is_set() or (time.monotonic() - start) > timeout:
                proc.kill()
                msg = "[cancelled]" if _CANCEL_EVENT.is_set() else f"[timed out after {timeout}s]"
                lines.append(msg + "\n")
                emit({"type": "tool_output", "chunk": msg + "\n"})
                break
            lines.append(raw_line)
            if len(lines) <= 400:
                emit({"type": "tool_output", "chunk": raw_line})
        rc = proc.wait(timeout=5)
        out = "".join(lines)
        if len(out) > 12000:
            out = out[:12000] + f"\n... [truncated {len(out) - 12000} chars]"
        return {"ok": rc == 0, "exit_code": rc, "stdout": out, "stderr": ""}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def _http_post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: int = 120) -> dict[str, Any]:
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            body = resp.read().decode("utf-8", errors="replace")
            return json.loads(body) if body else {}
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        try:
            err_json = json.loads(err_body)
            detail = err_json.get("error", err_json)
            if isinstance(detail, dict):
                detail = detail.get("message", json.dumps(detail))
        except json.JSONDecodeError:
            detail = err_body[:1000]
        raise RuntimeError(f"API HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error: {exc.reason}") from exc


def _http_stream_gemini(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    on_token: Callable[[str], None] | None = None,
    on_thought: Callable[[str], None] | None = None,
    timeout: int = 120,
) -> dict[str, Any]:
    """Stream tokens from Gemini streamGenerateContent?alt=sse and assemble a standard response dict."""
    data = json.dumps(payload).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data,
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    assembled_parts: list[dict[str, Any]] = []
    usage_meta: dict[str, Any] = {}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            for raw_line in resp:
                if _CANCEL_EVENT.is_set():
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                chunk_str = line[5:].strip()
                if not chunk_str or chunk_str == "[DONE]":
                    continue
                try:
                    chunk = json.loads(chunk_str)
                except json.JSONDecodeError:
                    continue
                if isinstance(chunk.get("usageMetadata"), dict):
                    usage_meta = chunk["usageMetadata"]
                candidates = chunk.get("candidates") or []
                if not candidates:
                    continue
                parts = ((candidates[0].get("content") or {}).get("parts")) or []
                for p in parts:
                    if not isinstance(p, dict):
                        continue
                    if "functionCall" in p:
                        assembled_parts.append(p)
                    elif p.get("thought") and p.get("text"):
                        delta = str(p["text"])
                        if on_thought:
                            on_thought(delta)
                        if assembled_parts and assembled_parts[-1].get("thought") and "text" in assembled_parts[-1]:
                            assembled_parts[-1]["text"] += delta
                        else:
                            assembled_parts.append(dict(p))
                    elif "text" in p and p["text"]:
                        delta = str(p["text"])
                        if on_token:
                            on_token(delta)
                        if (
                            assembled_parts
                            and "text" in assembled_parts[-1]
                            and not assembled_parts[-1].get("thought")
                            and "functionCall" not in assembled_parts[-1]
                        ):
                            assembled_parts[-1]["text"] += delta
                            if p.get("thoughtSignature"):
                                assembled_parts[-1]["thoughtSignature"] = p["thoughtSignature"]
                        else:
                            assembled_parts.append(dict(p))
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        try:
            err_json = json.loads(err_body)
            detail = err_json.get("error", err_json)
            if isinstance(detail, dict):
                detail = detail.get("message", json.dumps(detail))
        except json.JSONDecodeError:
            detail = err_body[:1000]
        raise RuntimeError(f"API HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error: {exc.reason}") from exc

    return {
        "candidates": [{"content": {"role": "model", "parts": assembled_parts}}],
        "usageMetadata": usage_meta,
    }


def _http_stream_openai(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str],
    on_token: Callable[[str], None] | None = None,
    on_thought: Callable[[str], None] | None = None,
    timeout: int = 120,
) -> dict[str, Any]:
    """Stream tokens, reasoning_content, and tool_calls from OpenAI/NVIDIA NIM SSE."""
    stream_payload = dict(payload)
    stream_payload["stream"] = True
    req = urllib.request.Request(
        url,
        data=json.dumps(stream_payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    content_chunks: list[str] = []
    reasoning_chunks: list[str] = []
    tool_calls_map: dict[int, dict[str, Any]] = {}
    usage: dict[str, Any] = {}
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            for raw_line in resp:
                if _CANCEL_EVENT.is_set():
                    break
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line.startswith("data:"):
                    continue
                chunk_str = line[5:].strip()
                if not chunk_str or chunk_str == "[DONE]":
                    continue
                try:
                    chunk = json.loads(chunk_str)
                except json.JSONDecodeError:
                    continue
                if isinstance(chunk.get("usage"), dict):
                    usage = chunk["usage"]
                choices = chunk.get("choices") or []
                if not choices:
                    continue
                delta = choices[0].get("delta") or {}
                rc = delta.get("reasoning_content")
                if rc:
                    reasoning_chunks.append(str(rc))
                    if on_thought:
                        on_thought(str(rc))
                ct = delta.get("content")
                if ct:
                    content_chunks.append(str(ct))
                    if on_token:
                        on_token(str(ct))
                for tc in delta.get("tool_calls") or []:
                    idx = int(tc.get("index") or 0)
                    slot = tool_calls_map.setdefault(
                        idx,
                        {"id": "", "type": "function", "function": {"name": "", "arguments": ""}},
                    )
                    if tc.get("id"):
                        slot["id"] = str(tc["id"])
                    fn = tc.get("function") or {}
                    if fn.get("name"):
                        slot["function"]["name"] += str(fn["name"])
                    if fn.get("arguments"):
                        slot["function"]["arguments"] += str(fn["arguments"])
    except urllib.error.HTTPError as exc:
        err_body = exc.read().decode("utf-8", errors="replace")
        try:
            err_json = json.loads(err_body)
            detail = err_json.get("error", err_json)
            if isinstance(detail, dict):
                detail = detail.get("message", json.dumps(detail))
        except json.JSONDecodeError:
            detail = err_body[:1000]
        raise RuntimeError(f"API HTTP {exc.code}: {detail}") from exc
    except urllib.error.URLError as exc:
        raise RuntimeError(f"Network error: {exc.reason}") from exc

    msg: dict[str, Any] = {"role": "assistant", "content": "".join(content_chunks)}
    if reasoning_chunks:
        msg["reasoning_content"] = "".join(reasoning_chunks)
    if tool_calls_map:
        msg["tool_calls"] = [tool_calls_map[k] for k in sorted(tool_calls_map)]
    return {"choices": [{"message": msg}], "usage": usage}


def _sanitize_session_id(sid: str) -> str:
    cleaned = "".join(ch for ch in str(sid) if ch.isalnum() or ch in {"-", "_"})
    return cleaned[:48]


class UsageTracker:
    def __init__(self, path: Path) -> None:
        self.path = path
        self.data: dict[str, Any] = self._load()

    def _load(self) -> dict[str, Any]:
        if self.path.is_file():
            try:
                d = json.loads(self.path.read_text(encoding="utf-8"))
                if isinstance(d, dict):
                    return d
            except (OSError, json.JSONDecodeError):
                pass
        return {"days": {}, "total_tokens": 0, "total_calls": 0}

    def _save(self) -> None:
        self.path.write_text(json.dumps(self.data, indent=2), encoding="utf-8")

    def record(self, prompt_tok: int, out_tok: int, total_tok: int, model: str) -> dict[str, Any]:
        day = _today_key()
        days = self.data.setdefault("days", {})
        rec = days.setdefault(day, {"prompt": 0, "output": 0, "total": 0, "calls": 0, "models": {}})
        rec["prompt"] += max(0, prompt_tok)
        rec["output"] += max(0, out_tok)
        rec["total"] += max(0, total_tok)
        rec["calls"] += 1
        rec["models"][model] = rec["models"].get(model, 0) + max(0, total_tok)
        self.data["total_tokens"] = int(self.data.get("total_tokens", 0)) + max(0, total_tok)
        self.data["total_calls"] = int(self.data.get("total_calls", 0)) + 1
        self._save()
        return self.summary()

    def summary(self, session_tokens: int = 0) -> dict[str, Any]:
        day = _today_key()
        today = (self.data.get("days") or {}).get(day) or {"prompt": 0, "output": 0, "total": 0, "calls": 0, "models": {}}
        return {
            "session_tokens": session_tokens,
            "today_tokens": int(today.get("total", 0)),
            "today_prompt": int(today.get("prompt", 0)),
            "today_output": int(today.get("output", 0)),
            "today_calls": int(today.get("calls", 0)),
            "today_models": today.get("models") or {},
            "all_time_tokens": int(self.data.get("total_tokens", 0)),
            "all_time_calls": int(self.data.get("total_calls", 0)),
        }


class AgentState:
    def __init__(self) -> None:
        self.config: dict[str, Any] = load_config()
        self.usage = UsageTracker(USAGE_PATH)
        self.session_id: str = ""
        self.title: str = "New Session"
        self.created_at: str = _now_iso()
        self.updated_at: str = _now_iso()
        self.session_tokens: int = 0
        self.gemini_history: list[dict[str, Any]] = []
        self.openai_history: list[dict[str, Any]] = []
        self.ui_log: list[dict[str, Any]] = []
        self.tasks: list[dict[str, str]] = []
        self.touched_paths: list[str] = []
        self.pending: dict[str, Any] | None = None
        self.is_running: bool = False
        self._load_or_init_active_session()

    def _session_path(self, sid: str) -> Path:
        return SESSIONS_DIR / f"{_sanitize_session_id(sid)}.json"

    def _load_or_init_active_session(self) -> None:
        SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
        self.new_session(save=False)

    def new_session(self, save: bool = True) -> str:
        self.session_id = f"s-{datetime.now().strftime('%Y%m%d-%H%M%S')}-{secrets.token_hex(2)}"
        self.title = "New Session"
        self.created_at = _now_iso()
        self.updated_at = self.created_at
        self.session_tokens = 0
        self.gemini_history = []
        self.openai_history = []
        self.ui_log = []
        self.tasks = []
        self.touched_paths = []
        self.pending = None
        if save:
            self.save_session()
        else:
            ACTIVE_SESSION_FILE.write_text(self.session_id, encoding="utf-8")
        return self.session_id

    def save_session(self) -> None:
        SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
        self.updated_at = _now_iso()
        payload = {
            "id": self.session_id,
            "title": self.title,
            "created_at": self.created_at,
            "updated_at": self.updated_at,
            "provider": self.config["provider"],
            "session_tokens": self.session_tokens,
            "gemini_history": self.gemini_history,
            "openai_history": self.openai_history,
            "tasks": self.tasks,
            "ui_log": self.ui_log[-250:],
        }
        self._session_path(self.session_id).write_text(json.dumps(payload, indent=2), encoding="utf-8")
        ACTIVE_SESSION_FILE.write_text(self.session_id, encoding="utf-8")

    def load_session(self, sid: str) -> dict[str, Any]:
        p = self._session_path(sid)
        if not p.is_file():
            raise RuntimeError(f"Session not found: {sid}")
        data = json.loads(p.read_text(encoding="utf-8"))
        self.session_id = _sanitize_session_id(data.get("id") or sid)
        self.title = str(data.get("title") or "Session")
        self.created_at = str(data.get("created_at") or _now_iso())
        self.updated_at = str(data.get("updated_at") or _now_iso())
        self.session_tokens = int(data.get("session_tokens") or 0)
        self.gemini_history = list(data.get("gemini_history") or [])
        self.openai_history = list(data.get("openai_history") or [])
        self.tasks = normalize_tasks(data.get("tasks") or [])
        self.touched_paths = []
        self.ui_log = list(data.get("ui_log") or [])
        self.pending = None
        ACTIVE_SESSION_FILE.write_text(self.session_id, encoding="utf-8")
        return self.snapshot()

    def list_sessions(self) -> list[dict[str, Any]]:
        SESSIONS_DIR.mkdir(parents=True, exist_ok=True)
        items: list[dict[str, Any]] = []
        for p in SESSIONS_DIR.glob("*.json"):
            try:
                data = json.loads(p.read_text(encoding="utf-8"))
                items.append(
                    {
                        "id": data.get("id") or p.stem,
                        "title": data.get("title") or "Session",
                        "updated_at": data.get("updated_at") or "",
                        "messages": len(data.get("ui_log") or []),
                        "tokens": int(data.get("session_tokens") or 0),
                        "active": (data.get("id") or p.stem) == self.session_id,
                    }
                )
            except (OSError, json.JSONDecodeError):
                continue
        items.sort(key=lambda x: x["updated_at"], reverse=True)
        return items[:50]

    def delete_session(self, sid: str) -> None:
        p = self._session_path(sid)
        if p.is_file():
            p.unlink()
        if _sanitize_session_id(sid) == self.session_id:
            existing = self.list_sessions()
            if existing:
                self.load_session(existing[0]["id"])
            else:
                self.new_session(save=False)

    def snapshot(self) -> dict[str, Any]:
        return {
            "session_id": self.session_id,
            "title": self.title,
            "session_tokens": self.session_tokens,
            "ui_log": self.ui_log,
            "tasks": self.tasks,
            "usage": self.usage.summary(self.session_tokens),
            "pending": (
                {
                    "id": self.pending["id"],
                    "tool": self.pending["current_call"]["name"],
                    "args": self.pending["current_call"]["args"],
                }
                if self.pending
                else None
            ),
        }

    def reset(self) -> None:
        self.new_session(save=False)

    def _tool_context(self) -> dict[str, Any]:
        return {
            "provider": self.config.get("provider"),
            "model": self.config.get("model"),
            "api_key": effective_api_key(self.config),
            "search_provider": self.config.get("search_provider") or "auto",
            "search_api_key": str(self.config.get("search_api_key") or "").strip(),
        }

    def _record_usage_from_response(self, data: dict[str, Any], emit: Callable[[dict[str, Any]], None] | None) -> None:
        model = str(self.config.get("model") or "unknown")
        meta = data.get("usageMetadata") or {}
        if meta:
            p = int(meta.get("promptTokenCount") or 0)
            c = int(meta.get("candidatesTokenCount") or 0)
            t = int(meta.get("totalTokenCount") or (p + c))
            self.session_tokens += t
            summary = self.usage.record(p, c, t, model)
            summary["session_tokens"] = self.session_tokens
            self._emit(emit, {"type": "usage", "usage": summary})
            return
        ou = data.get("usage") or {}
        if ou:
            p = int(ou.get("prompt_tokens") or 0)
            c = int(ou.get("completion_tokens") or 0)
            t = int(ou.get("total_tokens") or (p + c))
            self.session_tokens += t
            summary = self.usage.record(p, c, t, model)
            summary["session_tokens"] = self.session_tokens
            self._emit(emit, {"type": "usage", "usage": summary})

    def _drain_steering(self, is_gemini: bool, emit: Callable[[dict[str, Any]], None] | None) -> list[str]:
        with _STEER_LOCK:
            notes = list(_STEER_QUEUE)
            _STEER_QUEUE.clear()
        for note in notes:
            txt = f"[Mid-run Steering Note from User]\n{note}"
            self.ui_log.append({"type": "user", "text": f"[Steer] {note}"})
            self._emit(emit, {"type": "steer", "text": note})
            if is_gemini:
                self.gemini_history.append({"role": "user", "parts": [{"text": txt}]})
            else:
                self.openai_history.append({"role": "user", "content": txt})
            backend_log("MODEL", f"Applied mid-run steering note: {note[:80]}")
        return notes

    def _maybe_auto_compact(self, emit: Callable[[dict[str, Any]], None] | None, threshold: int = 120000) -> None:
        if estimate_history_chars(self.gemini_history, self.openai_history) <= threshold:
            return
        res = compact_histories(self.gemini_history, self.openai_history, self.ui_log, keep_last=6)
        backend_log("MODEL", f"Auto-compacted context ({res['before_chars']} -> {res['after_chars']} chars)")
        self._emit(emit, {"type": "focus", "text": f"Context auto-compacted (saved {res['saved_chars']:,} chars)"})

    def _fallback_config(self) -> tuple[dict[str, Any], str] | None:
        cfg = self.config
        cur = str(cfg.get("provider") or "gemini")
        if cur == "nvidia":
            gem_key = str(cfg.get("api_key") or os.environ.get("GEMINI_API_KEY") or "").strip()
            if gem_key:
                return ({**cfg, "provider": "gemini", "model": "gemini-3.5-flash-lite", "api_key": gem_key}, "gemini/gemini-3.5-flash-lite")
        elif cur == "gemini":
            nv_key = str(cfg.get("nvidia_api_key") or os.environ.get("NVIDIA_API_KEY") or "").strip()
            if nv_key:
                return ({**cfg, "provider": "nvidia", "model": "nvidia/nemotron-3.5-lightning-30b-a3b", "nvidia_api_key": nv_key}, "nvidia/nemotron-3.5-lightning-30b-a3b")
        return None

    def _is_retryable_err(self, exc: Exception) -> bool:
        s = str(exc).lower()
        return any(tok in s for tok in ("429", "500", "502", "503", "504", "timed out", "timeout", "temporarily unavailable", "connection reset", "eof"))

    def _call_gemini(
        self,
        extra_role: str = "",
        emit: Callable[[dict[str, Any]], None] | None = None,
        allow_stream: bool = True,
        cfg_override: dict[str, Any] | None = None,
        history_override: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        cfg = cfg_override or self.config
        api_key = effective_api_key(cfg)
        if not api_key:
            raise RuntimeError("Missing API key. Open Settings and add your Gemini API key (or set GEMINI_API_KEY).")
        model = str(cfg["model"]).strip() or "gemini-3.5-flash-lite"
        payload: dict[str, Any] = {
            "contents": history_override if history_override is not None else self.gemini_history,
            "tools": _all_gemini_tools(),
        }
        sys_prompt = effective_system_prompt(cfg, extra_role=extra_role, rel_paths=self.touched_paths, tasks=self.tasks)
        if sys_prompt:
            payload["system_instruction"] = {"parts": [{"text": sys_prompt}]}

        if emit is not None and allow_stream and _http_post_json is _ORIGINAL_HTTP_POST_JSON:
            url = f"https://generativelanguage.googleapis.com/v1beta/models/{urllib.parse.quote(model, safe='.-_')}:streamGenerateContent?alt=sse"
            return _http_stream_gemini(
                url,
                payload,
                {"x-goog-api-key": api_key},
                on_token=lambda tok: self._emit(emit, {"type": "token", "text": tok}),
                on_thought=lambda th: self._emit(emit, {"type": "thought_delta", "text": th}),
            )

        url = f"https://generativelanguage.googleapis.com/v1beta/models/{urllib.parse.quote(model, safe='.-_')}:generateContent"
        return _http_post_json(url, payload, {"x-goog-api-key": api_key})

    def _call_gemini_resilient(self, extra_role: str = "", emit: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                return self._call_gemini(extra_role=extra_role, emit=emit)
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                if not self._is_retryable_err(exc) or _CANCEL_EVENT.is_set():
                    break
                delay = 1.0 * (2 ** attempt)
                backend_log("ERR", f"Gemini retry {attempt+1}/2 in {delay:.0f}s: {str(exc)[:100]}")
                self._emit(emit, {"type": "focus", "text": f"Transient error — retrying in {delay:.0f}s ({attempt+1}/2)..."})
                time.sleep(delay)
        fb = self._fallback_config()
        if fb and self._is_retryable_err(last_exc or RuntimeError("")):
            fb_cfg, fb_label = fb
            backend_log("MODEL", f"Fallback -> {fb_label}")
            self._emit(emit, {"type": "focus", "text": f"Falling back to {fb_label}..."})
            summary_txt = "\n".join(str(p.get("text", "")) for m in self.gemini_history[-6:] for p in (m.get("parts") or []) if isinstance(p, dict) and p.get("text"))
            fb_data = self._call_openai(extra_role=extra_role, emit=emit, cfg_override=fb_cfg, messages_override=[{"role": "user", "content": summary_txt or "Continue."}])
            choice_msg = ((fb_data.get("choices") or [{}])[0]).get("message") or {}
            return {"candidates": [{"content": {"parts": [{"text": str(choice_msg.get("content") or "Done.")}]}}], "usage": fb_data.get("usage")}
        raise last_exc or RuntimeError("Model call failed")

    def _call_openai(
        self,
        extra_role: str = "",
        emit: Callable[[dict[str, Any]], None] | None = None,
        cfg_override: dict[str, Any] | None = None,
        messages_override: list[dict[str, Any]] | None = None,
        tools_override: list[dict[str, Any]] | None = None,
    ) -> dict[str, Any]:
        cfg = cfg_override or self.config
        if cfg.get("provider") == "nvidia":
            base_url = "https://integrate.api.nvidia.com/v1"
            default_model = "nvidia/nemotron-3.5-lightning-30b-a3b"
        else:
            base_url = str(cfg.get("base_url") or "https://api.openai.com/v1").rstrip("/")
            default_model = "gpt-4o-mini"
        url = f"{base_url}/chat/completions"
        api_key = effective_api_key(cfg)
        headers: dict[str, str] = {}
        if api_key:
            headers["Authorization"] = f"Bearer {api_key}"
        elif "localhost" not in base_url and "127.0.0.1" not in base_url:
            raise RuntimeError(
                "Missing NVIDIA API key. Open Settings, paste your nvapi- key from https://build.nvidia.com/, and save."
                if cfg.get("provider") == "nvidia"
                else "Missing API key. Open Settings and add your API key (or set OPENAI_API_KEY)."
            )
        messages = []
        sys_prompt = effective_system_prompt(cfg, extra_role=extra_role, rel_paths=self.touched_paths, tasks=self.tasks)
        if sys_prompt:
            messages.append({"role": "system", "content": sys_prompt})
        messages.extend(messages_override if messages_override is not None else self.openai_history)
        model_name = str(cfg["model"]).strip() or default_model
        payload: dict[str, Any] = {
            "model": model_name,
            "messages": messages,
        }
        use_tools = tools_override if tools_override is not None else _all_openai_tools()
        if use_tools:
            payload["tools"] = use_tools
            payload["tool_choice"] = "auto"
        if emit is not None and _http_post_json is _ORIGINAL_HTTP_POST_JSON:
            return _http_stream_openai(
                url,
                payload,
                headers,
                on_token=lambda tok: self._emit(emit, {"type": "token", "text": tok}),
                on_thought=lambda th: self._emit(emit, {"type": "thought_delta", "text": th}),
            )
        return _http_post_json(url, payload, headers)

    def _call_openai_resilient(self, extra_role: str = "", emit: Callable[[dict[str, Any]], None] | None = None) -> dict[str, Any]:
        last_exc: Exception | None = None
        for attempt in range(3):
            try:
                return self._call_openai(extra_role=extra_role, emit=emit)
            except Exception as exc:  # noqa: BLE001
                last_exc = exc
                if not self._is_retryable_err(exc) or _CANCEL_EVENT.is_set():
                    break
                delay = 1.0 * (2 ** attempt)
                backend_log("ERR", f"Model retry {attempt+1}/2 in {delay:.0f}s: {str(exc)[:100]}")
                self._emit(emit, {"type": "focus", "text": f"Transient error — retrying in {delay:.0f}s ({attempt+1}/2)..."})
                time.sleep(delay)
        fb = self._fallback_config()
        if fb and self._is_retryable_err(last_exc or RuntimeError("")):
            fb_cfg, fb_label = fb
            backend_log("MODEL", f"Fallback -> {fb_label}")
            self._emit(emit, {"type": "focus", "text": f"Falling back to {fb_label}..."})
            recent = "\n".join(f"{m.get('role')}: {str(m.get('content') or '')[:800]}" for m in self.openai_history[-6:] if m.get("content"))
            fb_data = self._call_gemini(extra_role=extra_role, emit=emit, cfg_override=fb_cfg, history_override=[{"role": "user", "parts": [{"text": recent or "Continue."}]}])
            parts = ((fb_data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or []
            txt = "\n".join(p.get("text", "") for p in parts if isinstance(p, dict) and p.get("text") and not p.get("thought"))
            return {"choices": [{"message": {"role": "assistant", "content": txt or "Done."}}], "usageMetadata": fb_data.get("usageMetadata")}
        raise last_exc or RuntimeError("Model call failed")

    def _emit(self, emit: Callable[[dict[str, Any]], None] | None, item: dict[str, Any]) -> None:
        if emit is not None:
            emit(item)

    def run_gemini_loop(
        self,
        events: list[dict[str, Any]],
        steps_used: int = 0,
        emit: Callable[[dict[str, Any]], None] | None = None,
        extra_role: str = "",
        record_final: bool = True,
    ) -> dict[str, Any]:
        cfg = self.config
        raw_max = int(cfg.get("max_steps") if cfg.get("max_steps") is not None else 0)
        unlimited = raw_max <= 0
        max_steps = 0 if unlimited else max(1, raw_max)
        max_lbl = "∞" if unlimited else str(max_steps)
        workspace = Path(cfg["workspace"])
        confirm = bool(cfg.get("confirm_commands", False))
        lock_ws = bool(cfg.get("lock_to_workspace", True))

        loop_t0 = time.monotonic()
        while unlimited or steps_used < max_steps:
            if _CANCEL_EVENT.is_set():
                return {"status": "done", "reply": "Stopped.", "events": events, "cancelled": True, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}
            self._drain_steering(True, emit)
            self._maybe_auto_compact(emit)
            steps_used += 1
            model_t0 = time.monotonic()
            model_name = str(cfg.get("model") or "gemini")
            self._emit(emit, {"type": "focus", "text": f"Step {steps_used}/{max_lbl} · Thinking ({model_name})..."})
            backend_log("MODEL", f"POST {model_name} (step {steps_used}/{max_lbl})")
            data = self._call_gemini_resilient(extra_role=extra_role, emit=emit)
            model_ms = int((time.monotonic() - model_t0) * 1000)
            backend_log("MODEL", f"<- {model_name} responded in {model_ms}ms")
            self._record_usage_from_response(data, emit)
            if _CANCEL_EVENT.is_set():
                return {"status": "done", "reply": "Stopped.", "events": events, "cancelled": True, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}

            candidates = data.get("candidates") or []
            if not candidates:
                return {"status": "done", "reply": "No response returned by model.", "events": events, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}
            content = candidates[0].get("content") or {}
            parts = content.get("parts") or []
            self.gemini_history.append({"role": "model", "parts": parts})

            calls = [p for p in parts if isinstance(p, dict) and "functionCall" in p]
            thoughts = [p.get("text", "") for p in parts if isinstance(p, dict) and p.get("thought") and p.get("text")]
            texts = [p.get("text", "") for p in parts if isinstance(p, dict) and "text" in p and not p.get("thought")]

            if thoughts:
                th = "\n".join(thoughts).strip()
                if th:
                    self.ui_log.append({"type": "thought", "text": th})
                    self._emit(emit, {"type": "thought", "text": th})

            if not calls:
                reply = "\n".join(texts).strip() or "Done."
                metrics = {"steps": steps_used, "tools": len(events), "elapsed_ms": int((time.monotonic() - loop_t0) * 1000)}
                if record_final:
                    self.ui_log.append({"type": "agent", "text": reply, "metrics": metrics})
                    self.save_session()
                return {"status": "done", "reply": reply, "events": events, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens), "metrics": metrics}

            responses: list[dict[str, Any]] = []
            for idx, part in enumerate(calls):
                if _CANCEL_EVENT.is_set():
                    return {"status": "done", "reply": "Stopped.", "events": events, "cancelled": True, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}
                fc = part["functionCall"]
                name = str(fc.get("name", ""))
                args = fc.get("args") if isinstance(fc.get("args"), dict) else {}
                if args.get("path"):
                    self.touched_paths.append(str(args["path"]))
                perm = evaluate_permission(name, args, load_permissions(PERMISSIONS_PATH), confirm)
                if perm == "deny":
                    result = {"ok": False, "error": f"Denied by permissions.json policy for {name}"}
                    ev = {"tool": name, "args": args, "result": result, "duration_ms": 0}
                    events.append(ev)
                    self.ui_log.append({"type": "tool", "event": ev})
                    self._emit(emit, {"type": "tool", "event": ev})
                    responses.append({"functionResponse": {"name": name, "response": {"output": result}}})
                    continue
                if perm == "ask":
                    approval_id = secrets.token_urlsafe(12)
                    self.pending = {
                        "id": approval_id,
                        "provider": "gemini",
                        "current_call": {"name": name, "args": args},
                        "remaining_calls": [
                            {
                                "name": str(p["functionCall"].get("name", "")),
                                "args": p["functionCall"].get("args") if isinstance(p["functionCall"].get("args"), dict) else {},
                            }
                            for p in calls[idx + 1 :]
                        ],
                        "collected_responses": responses,
                        "events": events,
                        "steps_used": steps_used,
                    }
                    self.save_session()
                    return {
                        "status": "approval_required",
                        "approval": {"id": approval_id, "tool": name, "args": args},
                        "events": events,
                        "session_id": self.session_id,
                        "usage": self.usage.summary(self.session_tokens),
                    }

                self._emit(emit, {"type": "focus", "text": f"Step {steps_used}/{max_lbl} · Running {name}..."})
                self._emit(emit, {"type": "tool_start", "tool": name, "args": args, "step": steps_used, "max_steps": max_steps})
                backend_log("TOOL", f"-> {name} {json.dumps(args)[:120]}")
                t0 = time.monotonic()
                result = _execute_tool_live(name, args, workspace, lock_ws, self._tool_context(), emit)
                dur_ms = int((time.monotonic() - t0) * 1000)
                backend_log("TOOL" if result.get("ok", True) else "ERR", f"<- {name} {'OK' if result.get('ok', True) else 'ERR'} ({dur_ms}ms)")
                ev = {"tool": name, "args": args, "result": result, "duration_ms": dur_ms}
                events.append(ev)
                self.ui_log.append({"type": "tool", "event": ev})
                self._emit(emit, {"type": "tool", "event": ev})
                responses.append({"functionResponse": {"name": name, "response": {"output": result}}})

            self.gemini_history.append({"role": "user", "parts": responses})

        reply = f"Stopped after reaching max steps ({max_steps})."
        self.ui_log.append({"type": "agent", "text": reply})
        self.save_session()
        return {"status": "done", "reply": reply, "events": events, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}

    def run_openai_loop(
        self,
        events: list[dict[str, Any]],
        steps_used: int = 0,
        emit: Callable[[dict[str, Any]], None] | None = None,
        extra_role: str = "",
        record_final: bool = True,
    ) -> dict[str, Any]:
        cfg = self.config
        raw_max = int(cfg.get("max_steps") if cfg.get("max_steps") is not None else 0)
        unlimited = raw_max <= 0
        max_steps = 0 if unlimited else max(1, raw_max)
        max_lbl = "∞" if unlimited else str(max_steps)
        workspace = Path(cfg["workspace"])
        confirm = bool(cfg.get("confirm_commands", False))
        lock_ws = bool(cfg.get("lock_to_workspace", True))

        loop_t0 = time.monotonic()
        while unlimited or steps_used < max_steps:
            if _CANCEL_EVENT.is_set():
                return {"status": "done", "reply": "Stopped.", "events": events, "cancelled": True, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}
            self._drain_steering(False, emit)
            self._maybe_auto_compact(emit)
            steps_used += 1
            model_t0 = time.monotonic()
            model_name = str(cfg.get("model") or cfg.get("provider") or "model")
            self._emit(emit, {"type": "focus", "text": f"Step {steps_used}/{max_lbl} · Thinking ({model_name})..."})
            backend_log("MODEL", f"POST {model_name} (step {steps_used}/{max_lbl})")
            data = self._call_openai_resilient(extra_role=extra_role, emit=emit)
            model_ms = int((time.monotonic() - model_t0) * 1000)
            backend_log("MODEL", f"<- {model_name} responded in {model_ms}ms")
            self._record_usage_from_response(data, emit)
            if _CANCEL_EVENT.is_set():
                return {"status": "done", "reply": "Stopped.", "events": events, "cancelled": True, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}

            choices = data.get("choices") or []
            if not choices:
                return {"status": "done", "reply": "No response returned by model.", "events": events, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}
            msg = choices[0].get("message") or {}
            rc_text = str(msg.get("reasoning_content") or "").strip()
            if rc_text:
                self.ui_log.append({"type": "thought", "text": rc_text})
                self._emit(emit, {"type": "thought", "text": rc_text})
            self.openai_history.append(msg)

            tool_calls = msg.get("tool_calls") or []
            if not tool_calls:
                reply = str(msg.get("content") or "Done.").strip()
                metrics = {"steps": steps_used, "tools": len(events), "elapsed_ms": int((time.monotonic() - loop_t0) * 1000)}
                if record_final:
                    self.ui_log.append({"type": "agent", "text": reply, "metrics": metrics})
                    self.save_session()
                return {"status": "done", "reply": reply, "events": events, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens), "metrics": metrics}

            for idx, tc in enumerate(tool_calls):
                if _CANCEL_EVENT.is_set():
                    return {"status": "done", "reply": "Stopped.", "events": events, "cancelled": True, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}
                tc_id = str(tc.get("id", ""))
                fn = tc.get("function") or {}
                name = str(fn.get("name", ""))
                raw_args = fn.get("arguments") or "{}"
                try:
                    args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
                except json.JSONDecodeError:
                    args = {}

                if args.get("path"):
                    self.touched_paths.append(str(args["path"]))
                perm = evaluate_permission(name, args, load_permissions(PERMISSIONS_PATH), confirm)
                if perm == "deny":
                    result = {"ok": False, "error": f"Denied by permissions.json policy for {name}"}
                    ev = {"tool": name, "args": args, "result": result, "duration_ms": 0}
                    events.append(ev)
                    self.ui_log.append({"type": "tool", "event": ev})
                    self._emit(emit, {"type": "tool", "event": ev})
                    self.openai_history.append({"role": "tool", "tool_call_id": tc_id, "content": json.dumps(result)})
                    continue
                if perm == "ask":
                    approval_id = secrets.token_urlsafe(12)
                    self.pending = {
                        "id": approval_id,
                        "provider": "openai_compatible",
                        "current_call": {"id": tc_id, "name": name, "args": args},
                        "remaining_calls": tool_calls[idx + 1 :],
                        "events": events,
                        "steps_used": steps_used,
                    }
                    self.save_session()
                    return {
                        "status": "approval_required",
                        "approval": {"id": approval_id, "tool": name, "args": args},
                        "events": events,
                        "session_id": self.session_id,
                        "usage": self.usage.summary(self.session_tokens),
                    }

                self._emit(emit, {"type": "focus", "text": f"Step {steps_used}/{max_lbl} · Running {name}..."})
                self._emit(emit, {"type": "tool_start", "tool": name, "args": args, "step": steps_used, "max_steps": max_steps})
                backend_log("TOOL", f"-> {name} {json.dumps(args)[:120]}")
                t0 = time.monotonic()
                result = _execute_tool_live(name, args, workspace, lock_ws, self._tool_context(), emit)
                dur_ms = int((time.monotonic() - t0) * 1000)
                backend_log("TOOL" if result.get("ok", True) else "ERR", f"<- {name} {'OK' if result.get('ok', True) else 'ERR'} ({dur_ms}ms)")
                ev = {"tool": name, "args": args, "result": result, "duration_ms": dur_ms}
                events.append(ev)
                self.ui_log.append({"type": "tool", "event": ev})
                self._emit(emit, {"type": "tool", "event": ev})
                self.openai_history.append(
                    {"role": "tool", "tool_call_id": tc_id, "content": json.dumps(result)}
                )

        reply = f"Stopped after reaching max steps ({max_steps})."
        self.ui_log.append({"type": "agent", "text": reply})
        self.save_session()
        return {"status": "done", "reply": reply, "events": events, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}

    def _build_user_payload(self, message: str, attachments: list[str] | None) -> tuple[str, list[dict[str, Any]], list[dict[str, Any]], list[str]]:
        ws = Path(self.config["workspace"]).resolve()
        attached_paths: list[str] = [str(p).strip() for p in (attachments or []) if str(p).strip()]
        inline_mime_prefixes = ("image/", "audio/", "video/")
        extra_text_blocks: list[str] = []
        gemini_parts: list[dict[str, Any]] = []
        openai_content_parts: list[dict[str, Any]] = []

        for rel_path in attached_paths:
            target = resolve_path(ws, rel_path, True)
            if not target.is_file():
                continue
            ext = target.suffix.lower()
            mime, _ = mimetypes.guess_type(target.name)
            mime = mime or "application/octet-stream"
            if ext == ".pdf":
                mime = "application/pdf"

            if ext in {".docx", ".xlsx", ".pptx"}:
                extracted = extract_office_text(target, 20000)
                extra_text_blocks.append(f"--- OFFICE DOCUMENT: {rel_path} ---\n{extracted}\n--- END ---")
                continue

            raw = target.read_bytes()
            is_binary_media = mime.startswith(inline_mime_prefixes) or mime == "application/pdf"
            if is_binary_media:
                if len(raw) > 12 * 1024 * 1024:
                    extra_text_blocks.append(f"[Attached file {rel_path} ({mime}) is over 12 MB; saved in workspace.]")
                    continue
                b64 = base64.b64encode(raw).decode("ascii")
                gemini_parts.append({"inline_data": {"mime_type": mime, "data": b64}})
                if mime.startswith("image/"):
                    openai_content_parts.append({"type": "image_url", "image_url": {"url": f"data:{mime};base64,{b64}"}})
                extra_text_blocks.append(f"[Attached binary file: {rel_path} ({mime}, {len(raw)} bytes)]")
            else:
                text_content = raw.decode("utf-8", errors="replace")[:20000]
                extra_text_blocks.append(f"--- FILE: {rel_path} ---\n{text_content}\n--- END FILE ---")

        full_text = message
        if extra_text_blocks:
            full_text = (message + "\n\n" + "\n\n".join(extra_text_blocks)).strip()
        return full_text, gemini_parts, openai_content_parts, attached_paths

    def handle_chat(
        self,
        message: str,
        attachments: list[str] | None = None,
        emit: Callable[[dict[str, Any]], None] | None = None,
        mode: str = "direct",
    ) -> dict[str, Any]:
        if self.pending is not None:
            raise RuntimeError("A tool action is waiting for approval or denial first.")
        _CANCEL_EVENT.clear()
        self.is_running = True
        try:
            if message.strip().lower() == "/compact":
                comp = compact_histories(self.gemini_history, self.openai_history, self.ui_log, keep_last=4)
                reply = f"Compacted context: **{comp['before_chars']:,} → {comp['after_chars']:,} chars** (saved {comp['saved_chars']:,}).\n\n{comp['summary']}"
                self.ui_log.append({"type": "user", "text": "/compact"})
                self.ui_log.append({"type": "agent", "text": reply})
                self.save_session()
                return {"status": "done", "reply": reply, "events": [], "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}

            expanded = expand_slash_skill(self.config, message)
            full_text, gemini_parts, openai_content_parts, attached_paths = self._build_user_payload(expanded, attachments)
            self.touched_paths.extend(attached_paths)
            ws = Path(self.config["workspace"]).resolve()

            # 1. Semantic Cache lookup (direct read-only Q&A, 0 tokens on hit)
            use_cache = bool(self.config.get("semantic_cache", True))
            if mode == "direct" and use_cache and not attached_paths:
                hit = SEMANTIC_CACHE.lookup(message, has_attachments=False)
                if hit:
                    checked = verify_output(str(hit.get("reply") or ""), ws, [])
                    reply = checked["sanitized"]
                    if self.title == "New Session" and not self.ui_log:
                        self.title = message.replace("\n", " ")[:48] or "Session"
                    self.ui_log.append({"type": "user", "text": message})
                    self.ui_log.append({"type": "agent", "text": reply, "metrics": {"cache_hit": True, "score": hit["score"], "steps": 0, "tools": 0, "elapsed_ms": 1}})
                    self.save_session()
                    self._emit(emit, {"type": "focus", "text": f"Semantic cache hit (sim={hit['score']}) · 0 tokens"})
                    backend_log("MODEL", f"CACHE HIT sim={hit['score']} for: {message[:70]}")
                    return {"status": "done", "reply": reply, "events": [], "cache_hit": True, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}

            # 2. Local RAG & Episodic Session Store retrieval
            rag_hits = retrieve_rag_context(message, ws, sessions_dir=SESSIONS_DIR, top_k=3)
            if rag_hits:
                rag_block = format_rag_prompt(rag_hits)
                full_text = f"{full_text}\n\n{rag_block}"
                backend_log("MODEL", f"RAG injected {len(rag_hits)} snippet(s): {', '.join(h['source'] for h in rag_hits)}")

            if not self.ui_log:
                sh = run_hooks("session_start", load_hooks(HOOKS_PATH), ws, {"event": "session_start"})
                ctx_lines = [f"[{h['name']}] {h['output']}" for h in sh if h.get("output")]
                if ctx_lines:
                    full_text = "\n".join(ctx_lines) + "\n\n" + full_text

            if self.title == "New Session" and not self.ui_log:
                self.title = message.replace("\n", " ")[:48] or "Session"
            display_user = message + (f"\n[Attached: {', '.join(attached_paths)}]" if attached_paths else "")
            self.ui_log.append({"type": "user", "text": display_user})

            if mode == "team":
                return self._run_team_pipeline(full_text, gemini_parts, openai_content_parts, emit)
            if mode == "parallel":
                return self._run_parallel_subagents(full_text, emit)

            # 3. Complexity Router (fast vs reasoning model)
            saved_cfg = self.config
            routed_cfg, tier, route_label = route_model_config(saved_cfg, message, bool(attached_paths), enabled=bool(saved_cfg.get("auto_route", False)))
            if routed_cfg is not saved_cfg:
                self._emit(emit, {"type": "focus", "text": f"Router: {route_label}"})
                backend_log("MODEL", f"Router: {route_label}")
                self.config = routed_cfg

            try:
                events: list[dict[str, Any]] = []
                if self.config["provider"] == "gemini":
                    self.gemini_history.append({"role": "user", "parts": [{"text": full_text}] + gemini_parts})
                    res = self.run_gemini_loop(events, emit=emit)
                else:
                    if openai_content_parts:
                        self.openai_history.append({"role": "user", "content": [{"type": "text", "text": full_text}] + openai_content_parts})
                    else:
                        self.openai_history.append({"role": "user", "content": full_text})
                    res = self.run_openai_loop(events, emit=emit)

                # 4. Output Guardrails & Verification Gate (with 1 self-correction pass)
                if res.get("status") == "done" and not res.get("cancelled"):
                    checked = verify_output(str(res.get("reply") or ""), ws, res.get("events") or [])
                    if not checked["ok"]:
                        issues_str = "; ".join(checked["issues"])
                        backend_log("ERR", f"Guardrail failed: {issues_str}")
                        fix_prompt = f"[Output Verification Failed] Issues: {issues_str}. Fix them and provide a corrected verified response."
                        if self.config["provider"] == "gemini":
                            self.gemini_history.append({"role": "user", "parts": [{"text": fix_prompt}]})
                            res = self.run_gemini_loop(events, emit=emit)
                        else:
                            self.openai_history.append({"role": "user", "content": fix_prompt})
                            res = self.run_openai_loop(events, emit=emit)
                        checked = verify_output(str(res.get("reply") or ""), ws, res.get("events") or [])
                    res["reply"] = checked["sanitized"]
                    res["guardrails"] = {"ok": checked["ok"], "issues": checked["issues"], "tier": tier, "rag_hits": len(rag_hits)}
                    if self.ui_log and self.ui_log[-1].get("type") == "agent":
                        self.ui_log[-1]["text"] = checked["sanitized"]
                        self.save_session()
                    if use_cache:
                        SEMANTIC_CACHE.store(
                            message,
                            checked["sanitized"],
                            model=str(self.config.get("model") or ""),
                            has_attachments=bool(attached_paths),
                            had_tools=bool(res.get("events")),
                        )
                return res
            finally:
                self.config = saved_cfg
        finally:
            self.is_running = False

    def _run_team_pipeline(
        self,
        full_text: str,
        gemini_parts: list[dict[str, Any]],
        openai_content_parts: list[dict[str, Any]],
        emit: Callable[[dict[str, Any]], None] | None,
    ) -> dict[str, Any]:
        """Role-based multi-agent flow: Planner -> Builder -> Verifier."""
        events: list[dict[str, Any]] = []
        is_gemini = self.config["provider"] == "gemini"

        def _stage(role_name: str, role_prompt: str, prompt_text: str, with_media: bool = False) -> dict[str, Any]:
            self._emit(emit, {"type": "stage", "role": role_name})
            if is_gemini:
                parts = [{"text": prompt_text}] + (gemini_parts if with_media else [])
                self.gemini_history.append({"role": "user", "parts": parts})
                return self.run_gemini_loop(events, emit=emit, extra_role=role_prompt, record_final=False)
            if with_media and openai_content_parts:
                self.openai_history.append({"role": "user", "content": [{"type": "text", "text": prompt_text}] + openai_content_parts})
            else:
                self.openai_history.append({"role": "user", "content": prompt_text})
            return self.run_openai_loop(events, emit=emit, extra_role=role_prompt, record_final=False)

        # 1. Planner
        plan_res = _stage(
            "Planner",
            "You are the PLANNER agent. Output ONLY a concise numbered execution plan (3-6 steps) for the task. Do not modify files yet.",
            f"Create a concise execution plan for:\n{full_text}",
            with_media=True,
        )
        if plan_res.get("status") == "approval_required" or plan_res.get("cancelled"):
            return plan_res
        plan_text = plan_res.get("reply") or ""
        self.ui_log.append({"type": "stage", "role": "Planner", "text": plan_text})
        self._emit(emit, {"type": "stage_done", "role": "Planner", "text": plan_text})

        # 2. Builder
        build_res = _stage(
            "Builder",
            "You are the BUILDER agent. Execute the plan strictly using workspace tools. Write clean code/files and complete every step.",
            f"Execute this plan:\n{plan_text}\n\nOriginal request:\n{full_text}",
        )
        if build_res.get("status") == "approval_required" or build_res.get("cancelled"):
            return build_res
        build_text = build_res.get("reply") or ""
        self.ui_log.append({"type": "stage", "role": "Builder", "text": build_text})
        self._emit(emit, {"type": "stage_done", "role": "Builder", "text": build_text})

        # 3. Verifier
        verify_res = _stage(
            "Verifier",
            "You are the VERIFIER agent. Verify outputs/tests/files produced by Builder using tools, fix minor issues if found, and report the final PASS/FAIL result concisely.",
            f"Verify that the original request is fully completed and tested:\n{full_text}\n\nBuilder reported:\n{build_text}",
        )
        if verify_res.get("status") == "approval_required" or verify_res.get("cancelled"):
            return verify_res
        final_reply = verify_res.get("reply") or "Done."
        self.ui_log.append({"type": "stage", "role": "Verifier", "text": final_reply})
        self.ui_log.append({"type": "agent", "text": final_reply})
        self.save_session()
        return {"status": "done", "reply": final_reply, "events": events, "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}

    def _run_parallel_subagents(
        self,
        full_text: str,
        emit: Callable[[dict[str, Any]], None] | None,
    ) -> dict[str, Any]:
        """Run 4 specialized subagents (Security, Tester, Docs, Optimizer) concurrently."""
        specialists = [
            ("Security", "You are the SECURITY reviewer subagent. Identify concrete security risks, secret leaks, input validation gaps, and safe fixes in <=6 bullets."),
            ("Tester", "You are the TESTER subagent. List concrete unit/boundary/fault test cases and verification commands needed in <=6 bullets."),
            ("Docs", "You are the DOCS subagent. Provide concise documentation/architecture summary and API notes in <=6 bullets."),
            ("Optimizer", "You are the OPTIMIZER subagent. Identify concrete performance, reliability, and simplification improvements in <=6 bullets."),
        ]
        is_gemini = self.config["provider"] == "gemini"
        ws = Path(self.config["workspace"]).resolve()
        ws_files = sorted(str(p.relative_to(ws)).replace("\\", "/") for p in ws.rglob("*") if p.is_file() and "__pycache__" not in p.parts)[:30]
        shared_ctx = f"Task:\n{full_text}\n\nWorkspace files ({len(ws_files)}): {', '.join(ws_files)}"
        self._emit(emit, {"type": "focus", "text": "Parallel subagents: Security · Tester · Docs · Optimizer..."})
        backend_log("MODEL", "Parallel subagents spawned (4 workers)")

        def _worker(role: str, sys_role: str) -> tuple[str, str]:
            try:
                if is_gemini:
                    data = self._call_gemini(extra_role=sys_role, emit=None, allow_stream=False, history_override=[{"role": "user", "parts": [{"text": shared_ctx}]}])
                    parts = ((data.get("candidates") or [{}])[0].get("content") or {}).get("parts") or []
                    txt = "\n".join(p.get("text", "") for p in parts if isinstance(p, dict) and p.get("text") and not p.get("thought")).strip()
                else:
                    data = self._call_openai(extra_role=sys_role, emit=None, messages_override=[{"role": "user", "content": shared_ctx}], tools_override=[])
                    msg = ((data.get("choices") or [{}])[0]).get("message") or {}
                    txt = str(msg.get("content") or "").strip()
                return role, txt or "(no output)"
            except Exception as exc:  # noqa: BLE001
                return role, f"Error: {exc}"

        results: dict[str, str] = {}
        with ThreadPoolExecutor(max_workers=4) as pool:
            futs = [pool.submit(_worker, r, p) for r, p in specialists]
            for fut in as_completed(futs):
                role, txt = fut.result()
                results[role] = txt
                self.ui_log.append({"type": "stage", "role": f"Parallel · {role}", "text": txt})
                self._emit(emit, {"type": "stage", "role": f"Parallel · {role}"})
                self._emit(emit, {"type": "stage_done", "role": f"Parallel · {role}", "text": txt})

        ordered = [f"### {r}\n{results.get(r, '')}" for r, _ in specialists]
        final_reply = "## Parallel Subagent Report\n\n" + "\n\n".join(ordered)
        self.ui_log.append({"type": "agent", "text": final_reply})
        self.save_session()
        return {"status": "done", "reply": final_reply, "events": [], "session_id": self.session_id, "usage": self.usage.summary(self.session_tokens)}

    def handle_approval(
        self,
        approval_id: str,
        approved: bool,
        emit: Callable[[dict[str, Any]], None] | None = None,
    ) -> dict[str, Any]:
        pending = self.pending
        if not pending or pending["id"] != approval_id:
            raise RuntimeError("No matching pending approval found.")
        self.pending = None
        _CANCEL_EVENT.clear()

        cfg = self.config
        workspace = Path(cfg["workspace"])
        confirm = bool(cfg.get("confirm_commands", True))
        lock_ws = bool(cfg.get("lock_to_workspace", True))
        events: list[dict[str, Any]] = list(pending["events"])
        steps_used: int = int(pending["steps_used"])

        cur = pending["current_call"]
        if approved:
            result = execute_tool(cur["name"], cur["args"], workspace, lock_ws, context=self._tool_context())
        else:
            result = {"ok": False, "error": "Action denied by user."}
        ev = {"tool": cur["name"], "args": cur["args"], "result": result, "approved": approved}
        events.append(ev)
        self.ui_log.append({"type": "tool", "event": ev})
        self._emit(emit, {"type": "tool", "event": ev})

        if pending["provider"] == "gemini":
            responses = list(pending["collected_responses"])
            responses.append({"functionResponse": {"name": cur["name"], "response": {"output": result}}})
            remaining = list(pending["remaining_calls"])
            for idx, call in enumerate(remaining):
                if requires_confirmation(call["name"], confirm):
                    new_id = secrets.token_urlsafe(12)
                    self.pending = {
                        "id": new_id,
                        "provider": "gemini",
                        "current_call": call,
                        "remaining_calls": remaining[idx + 1 :],
                        "collected_responses": responses,
                        "events": events,
                        "steps_used": steps_used,
                    }
                    return {
                        "status": "approval_required",
                        "approval": {"id": new_id, "tool": call["name"], "args": call["args"]},
                        "events": events,
                        "session_id": self.session_id,
                        "usage": self.usage.summary(self.session_tokens),
                    }
                r = execute_tool(call["name"], call["args"], workspace, lock_ws, context=self._tool_context())
                ev2 = {"tool": call["name"], "args": call["args"], "result": r}
                events.append(ev2)
                self.ui_log.append({"type": "tool", "event": ev2})
                self._emit(emit, {"type": "tool", "event": ev2})
                responses.append({"functionResponse": {"name": call["name"], "response": {"output": r}}})
            self.gemini_history.append({"role": "user", "parts": responses})
            return self.run_gemini_loop(events, steps_used=steps_used, emit=emit)

        self.openai_history.append({"role": "tool", "tool_call_id": cur["id"], "content": json.dumps(result)})
        remaining_tc = list(pending["remaining_calls"])
        for idx, tc in enumerate(remaining_tc):
            tc_id = str(tc.get("id", ""))
            fn = tc.get("function") or {}
            name = str(fn.get("name", ""))
            raw_args = fn.get("arguments") or "{}"
            try:
                args = json.loads(raw_args) if isinstance(raw_args, str) else dict(raw_args)
            except json.JSONDecodeError:
                args = {}
            if requires_confirmation(name, confirm):
                new_id = secrets.token_urlsafe(12)
                self.pending = {
                    "id": new_id,
                    "provider": "openai_compatible",
                    "current_call": {"id": tc_id, "name": name, "args": args},
                    "remaining_calls": remaining_tc[idx + 1 :],
                    "events": events,
                    "steps_used": steps_used,
                }
                return {
                    "status": "approval_required",
                    "approval": {"id": new_id, "tool": name, "args": args},
                    "events": events,
                    "session_id": self.session_id,
                    "usage": self.usage.summary(self.session_tokens),
                }
            r = execute_tool(name, args, workspace, lock_ws, context=self._tool_context())
            ev2 = {"tool": name, "args": args, "result": r}
            events.append(ev2)
            self.ui_log.append({"type": "tool", "event": ev2})
            self._emit(emit, {"type": "tool", "event": ev2})
            self.openai_history.append({"role": "tool", "tool_call_id": tc_id, "content": json.dumps(r)})
        return self.run_openai_loop(events, steps_used=steps_used, emit=emit)


_ORIGINAL_HTTP_POST_JSON = _http_post_json
STATE = AgentState()


def _run_scheduled_task(task: dict[str, Any]) -> dict[str, Any]:
    with _LOCK:
        if STATE.is_running or STATE.pending is not None:
            return {"ok": False, "summary": "Skipped: Relay is currently busy."}
        prev_sid = STATE.session_id
        STATE.new_session(save=False)
        STATE.title = f"[Auto] {task.get('name', 'Task')}"[:48]
        try:
            res = STATE.handle_chat(str(task["prompt"]))
            summary = str(res.get("reply") or res.get("status") or "Done.")
            STATE.save_session()
            return {"ok": True, "summary": summary}
        finally:
            if prev_sid and STATE._session_path(prev_sid).is_file():
                try:
                    STATE.load_session(prev_sid)
                except Exception:  # noqa: BLE001
                    pass


SCHEDULER = TaskScheduler(SCHEDULES_PATH, _run_scheduled_task)


class ExecutorHandler(BaseHTTPRequestHandler):
    def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
        msg = f"{self.address_string()} - {format % args}"
        print(f"[relay] {msg}")
        if "/api/logs" not in msg and "/api/files/version" not in msg:
            backend_log("HTTP", msg)

    def _is_loopback_client(self) -> bool:
        try:
            return ipaddress.ip_address(self.client_address[0]).is_loopback
        except ValueError:
            return False

    def _is_allowed_host(self, host_value: str) -> bool:
        host_only = host_value.strip().lower()
        if not host_only:
            return True
        if ":" in host_only and not host_only.startswith("["):
            name, _, port_str = host_only.rpartition(":")
            if port_str and port_str != str(PORT):
                return False
            host_only = name
        if host_only in {"localhost", "127.0.0.1", "::1"}:
            return True
        if not bool(STATE.config.get("lan_mode", True)):
            return False
        try:
            ip = ipaddress.ip_address(host_only)
            return ip.is_private or ip.is_loopback
        except ValueError:
            return False

    def _is_local_origin(self) -> bool:
        if not self._is_allowed_host((self.headers.get("Host") or "").lower()):
            return False
        origin = (self.headers.get("Origin") or "").lower()
        if origin and not self._is_allowed_host(urllib.parse.urlparse(origin).netloc):
            return False
        return True

    def _is_authorized(self) -> bool:
        if self._is_loopback_client():
            return True
        expected = str(STATE.config.get("access_pin") or "")
        provided = str(self.headers.get("X-Relay-PIN") or "").strip()
        return bool(expected and provided and secrets.compare_digest(provided, expected))

    def _is_auth_with_query_pin(self, qs: dict[str, list[str]]) -> bool:
        if self._is_authorized():
            return True
        pin_param = (qs.get("pin") or [""])[0].strip()
        expected = str(STATE.config.get("access_pin") or "")
        return bool(expected and pin_param and secrets.compare_digest(pin_param, expected))

    def _send_json(self, code: int, data: dict[str, Any]) -> None:
        raw = json.dumps(data).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(raw)

    def _send_sse(self, event_obj: dict[str, Any]) -> None:
        self.wfile.write(f"data: {json.dumps(event_obj)}\n\n".encode("utf-8"))
        self.wfile.flush()

    def _read_json(self) -> dict[str, Any]:
        length = int(self.headers.get("Content-Length") or "0")
        if length <= 0:
            return {}
        raw = self.rfile.read(length).decode("utf-8", errors="replace")
        return json.loads(raw) if raw else {}

    def do_GET(self) -> None:  # noqa: N802
        if not self._is_local_origin():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden host/origin"})
            return
        parsed = urllib.parse.urlparse(self.path)
        path = parsed.path
        qs = urllib.parse.parse_qs(parsed.query)

        if path in {"/", "/index.html"}:
            raw = (STATIC_DIR / "index.html").read_bytes()
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)
            return
        pwa_assets = {
            "/manifest.json": ("manifest.json", "application/manifest+json; charset=utf-8"),
            "/sw.js": ("sw.js", "application/javascript; charset=utf-8"),
            "/static/icon.svg": ("icon.svg", "image/svg+xml"),
            "/static/icon-192.png": ("icon-192.png", "image/png"),
            "/static/icon-512.png": ("icon-512.png", "image/png"),
        }
        if path in pwa_assets:
            fname, ctype = pwa_assets[path]
            fpath = STATIC_DIR / fname
            if fpath.is_file():
                raw = fpath.read_bytes()
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Cache-Control", "no-cache" if fname == "sw.js" else "public, max-age=3600")
                self.end_headers()
                self.wfile.write(raw)
                return
        if path == "/api/health":
            self._send_json(HTTPStatus.OK, {"ok": True, "tls": _tls_enabled()})
            return

        if path in {"/api/file/download", "/api/file/raw"}:
            if not self._is_auth_with_query_pin(qs):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "PIN required", "pin_required": True})
                return
            rel_path = (qs.get("path") or [""])[0]
            with _LOCK:
                try:
                    ws = Path(STATE.config["workspace"]).resolve()
                    target = resolve_path(ws, rel_path, True)
                    if not target.is_file():
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found"})
                        return
                    raw = target.read_bytes()
                    mime, _ = mimetypes.guess_type(target.name)
                    if target.suffix.lower() == ".pdf":
                        mime = "application/pdf"
                    self.send_response(HTTPStatus.OK)
                    self.send_header("Content-Type", mime or "application/octet-stream")
                    if path == "/api/file/download":
                        self.send_header("Content-Disposition", f'attachment; filename="{target.name}"')
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(raw)
                except Exception as exc:  # noqa: BLE001
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return

        if path == "/api/sessions/export":
            if not self._is_auth_with_query_pin(qs):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "PIN required", "pin_required": True})
                return
            sid = _sanitize_session_id((qs.get("id") or [STATE.session_id])[0])
            fmt = (qs.get("format") or ["md"])[0].lower()
            with _LOCK:
                sp = STATE._session_path(sid)
                if sp.is_file():
                    sdata = json.loads(sp.read_text(encoding="utf-8"))
                elif sid == STATE.session_id:
                    sdata = {
                        "id": STATE.session_id,
                        "title": STATE.title,
                        "updated_at": STATE.updated_at,
                        "session_tokens": STATE.session_tokens,
                        "ui_log": STATE.ui_log,
                    }
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Session not found"})
                    return
            if fmt == "html":
                raw = _export_session_html(sdata).encode("utf-8")
                ctype, ext = "text/html; charset=utf-8", "html"
            else:
                raw = _export_session_md(sdata).encode("utf-8")
                ctype, ext = "text/markdown; charset=utf-8", "md"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", f'attachment; filename="relay-{sid}.{ext}"')
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)
            return

        if not self._is_authorized():
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "PIN required", "pin_required": True})
            return

        if path == "/api/config":
            with _LOCK:
                self._send_json(HTTPStatus.OK, public_config(STATE.config, is_loopback=self._is_loopback_client()))
            return
        if path == "/api/usage":
            with _LOCK:
                self._send_json(HTTPStatus.OK, STATE.usage.summary(STATE.session_tokens))
            return
        if path == "/api/logs":
            with _LOG_LOCK:
                self._send_json(HTTPStatus.OK, {"logs": list(_BACKEND_LOGS[-120:])})
            return
        if path == "/api/sessions":
            with _LOCK:
                self._send_json(HTTPStatus.OK, {"sessions": STATE.list_sessions(), "current": STATE.snapshot()})
            return
        if path == "/api/memory":
            with _LOCK:
                self._send_json(HTTPStatus.OK, {"content": read_workspace_memory(STATE.config)})
            return
        if path == "/api/skills":
            with _LOCK:
                self._send_json(HTTPStatus.OK, {"skills": list_skills(STATE.config)})
            return
        if path == "/api/schedules":
            self._send_json(HTTPStatus.OK, {"schedules": SCHEDULER.list_tasks()})
            return
        if path == "/api/permissions":
            self._send_json(HTTPStatus.OK, load_permissions(PERMISSIONS_PATH))
            return
        if path == "/api/hooks":
            self._send_json(HTTPStatus.OK, load_hooks(HOOKS_PATH))
            return
        if path == "/api/plugins":
            self._send_json(HTTPStatus.OK, load_plugins(PLUGINS_PATH))
            return
        if path == "/api/cache":
            self._send_json(HTTPStatus.OK, SEMANTIC_CACHE.stats())
            return
        if path == "/api/mcp":
            self._send_json(HTTPStatus.OK, load_mcp_servers(MCP_PATH))
            return
        if path == "/api/tasks":
            with _LOCK:
                self._send_json(HTTPStatus.OK, {"tasks": STATE.tasks})
            return
        if path == "/api/git/status":
            with _LOCK:
                ws = Path(STATE.config["workspace"]).resolve()
                if not (ws / ".git").exists():
                    self._send_json(HTTPStatus.OK, {"ok": True, "is_repo": False})
                    return
                br = git_run(ws, ["branch", "--show-current"])
                st = git_run(ws, ["status", "--short"])
                lg = git_run(ws, ["log", "-n", "5", "--oneline"])
                self._send_json(
                    HTTPStatus.OK,
                    {
                        "ok": True,
                        "is_repo": True,
                        "branch": (br.get("stdout") or "").strip() or "main",
                        "status": (st.get("stdout") or "").strip(),
                        "log": (lg.get("stdout") or "").strip(),
                    },
                )
            return
        if path == "/api/git/diff":
            rel = (qs.get("path") or [""])[0].strip()
            with _LOCK:
                ws = Path(STATE.config["workspace"]).resolve()
                args = ["diff"] + ([rel] if rel else [])
                self._send_json(HTTPStatus.OK, git_run(ws, args))
            return
        if path == "/api/files/version":
            with _LOCK:
                ws = Path(STATE.config["workspace"]).resolve()
                self._send_json(HTTPStatus.OK, {"version": _workspace_version(ws)})
            return
        if path == "/api/tests/discover":
            with _LOCK:
                ws = Path(STATE.config["workspace"]).resolve()
                self._send_json(HTTPStatus.OK, {"files": _discover_tests(ws)})
            return
        if path == "/api/files":
            with _LOCK:
                ws = Path(STATE.config["workspace"]).resolve()
                ws.mkdir(parents=True, exist_ok=True)
                items = []
                for p in sorted(ws.rglob("*")):
                    try:
                        rel = p.relative_to(ws)
                    except ValueError:
                        continue
                    if any(part in {".git", "__pycache__", "node_modules"} for part in rel.parts):
                        continue
                    if len(items) >= 300:
                        break
                    items.append(
                        {
                            "path": rel.as_posix(),
                            "type": "dir" if p.is_dir() else "file",
                            "size": p.stat().st_size if p.is_file() else None,
                        }
                    )
                self._send_json(HTTPStatus.OK, {"workspace": str(ws), "items": items})
            return
        if path == "/api/file":
            rel_path = (qs.get("path") or [""])[0]
            with _LOCK:
                try:
                    ws = Path(STATE.config["workspace"]).resolve()
                    target = resolve_path(ws, rel_path, True)
                    if not target.is_file():
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found"})
                        return
                    ext = target.suffix.lower()
                    rel_posix = target.relative_to(ws).as_posix()
                    if ext in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".svg"}:
                        self._send_json(HTTPStatus.OK, {"path": rel_posix, "media": "image", "editable": False, "is_html": False, "content": ""})
                        return
                    if ext == ".pdf":
                        self._send_json(HTTPStatus.OK, {"path": rel_posix, "media": "pdf", "editable": False, "is_html": False, "content": ""})
                        return
                    if ext in {".docx", ".xlsx", ".pptx"}:
                        text = extract_office_text(target, 30000)
                        self._send_json(HTTPStatus.OK, {"path": rel_posix, "media": "text", "content": text, "truncated": False, "editable": False, "is_html": False})
                        return
                    text = target.read_text(encoding="utf-8", errors="replace")
                    self._send_json(
                        HTTPStatus.OK,
                        {
                            "path": rel_posix,
                            "media": "text",
                            "content": text[:40000],
                            "truncated": len(text) > 40000,
                            "editable": len(text) <= 40000 and ext != ".zip",
                            "is_html": ext in {".html", ".htm"},
                        },
                    )
                except Exception as exc:  # noqa: BLE001
                    self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

    def do_POST(self) -> None:  # noqa: N802
        if not self._is_local_origin():
            self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden host/origin"})
            return
        path = urllib.parse.urlparse(self.path).path
        try:
            body = self._read_json()
        except json.JSONDecodeError:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid JSON body"})
            return

        if path == "/api/unlock":
            pin = str(body.get("pin") or "").strip()
            expected = str(STATE.config.get("access_pin") or "")
            if self._is_loopback_client() or (expected and secrets.compare_digest(pin, expected)):
                self._send_json(HTTPStatus.OK, {"ok": True})
                return
            time.sleep(0.5)
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid PIN", "pin_required": True})
            return

        if path == "/api/sessions/export":
            if not self._is_auth_with_query_pin(qs):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "PIN required", "pin_required": True})
                return
            sid = _sanitize_session_id((qs.get("id") or [STATE.session_id])[0])
            fmt = (qs.get("format") or ["md"])[0].lower()
            with _LOCK:
                sp = STATE._session_path(sid)
                if sp.is_file():
                    sdata = json.loads(sp.read_text(encoding="utf-8"))
                elif sid == STATE.session_id:
                    sdata = {
                        "id": STATE.session_id,
                        "title": STATE.title,
                        "updated_at": STATE.updated_at,
                        "session_tokens": STATE.session_tokens,
                        "ui_log": STATE.ui_log,
                    }
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Session not found"})
                    return
            if fmt == "html":
                raw = _export_session_html(sdata).encode("utf-8")
                ctype, ext = "text/html; charset=utf-8", "html"
            else:
                raw = _export_session_md(sdata).encode("utf-8")
                ctype, ext = "text/markdown; charset=utf-8", "md"
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Disposition", f'attachment; filename="relay-{sid}.{ext}"')
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(raw)
            return

        if not self._is_authorized():
            self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "PIN required", "pin_required": True})
            return

        if path == "/api/stop":
            _CANCEL_EVENT.set()
            ws = Path(STATE.config["workspace"]).resolve()
            run_hooks("on_stop", load_hooks(HOOKS_PATH), ws, {"event": "on_stop"})
            self._send_json(HTTPStatus.OK, {"ok": True})
            return

        if path == "/api/steer":
            note = str(body.get("message") or "").strip()
            if not note:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Steering message cannot be empty"})
                return
            with _STEER_LOCK:
                _STEER_QUEUE.append(note)
            backend_log("MODEL", f"Queued steering note: {note[:100]}")
            self._send_json(HTTPStatus.OK, {"ok": True, "queued": len(_STEER_QUEUE)})
            return

        if path == "/api/compact":
            with _LOCK:
                comp = compact_histories(STATE.gemini_history, STATE.openai_history, STATE.ui_log, keep_last=4)
                STATE.save_session()
            self._send_json(HTTPStatus.OK, comp)
            return

        if path == "/api/permissions":
            if isinstance(body, dict):
                save_orch_json(PERMISSIONS_PATH, body)
                self._send_json(HTTPStatus.OK, {"ok": True, "permissions": body})
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
            return

        if path == "/api/hooks":
            if isinstance(body, dict):
                save_orch_json(HOOKS_PATH, body)
                self._send_json(HTTPStatus.OK, {"ok": True, "hooks": body})
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
            return

        if path == "/api/plugins":
            if isinstance(body, dict):
                save_orch_json(PLUGINS_PATH, body)
                self._send_json(HTTPStatus.OK, {"ok": True, "plugins": body})
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
            return

        if path == "/api/cache/clear":
            SEMANTIC_CACHE.clear()
            self._send_json(HTTPStatus.OK, {"ok": True, **SEMANTIC_CACHE.stats()})
            return

        if path == "/api/rag/search":
            q = str(body.get("query") or "").strip()
            ws = Path(STATE.config["workspace"]).resolve()
            hits = retrieve_rag_context(q, ws, sessions_dir=SESSIONS_DIR, top_k=5)
            self._send_json(HTTPStatus.OK, {"ok": True, "hits": hits})
            return

        if path == "/api/mcp":
            if isinstance(body, dict):
                save_orch_json(MCP_PATH, body)
                self._send_json(HTTPStatus.OK, {"ok": True, "mcp": body})
            else:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Expected JSON object"})
            return

        if path == "/api/mcp/call":
            cmd = body.get("command")
            method = str(body.get("method") or "tools/list")
            params = body.get("params") if isinstance(body.get("params"), dict) else {}
            if not isinstance(cmd, list) or not cmd:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "command must be a non-empty list"})
                return
            res = mcp_call_stdio([str(c) for c in cmd], method, params)
            self._send_json(HTTPStatus.OK, res)
            return

        if path == "/api/tasks":
            with _LOCK:
                STATE.tasks = normalize_tasks(body.get("tasks") if isinstance(body, dict) else [])
                STATE.save_session()
                self._send_json(HTTPStatus.OK, {"ok": True, "tasks": STATE.tasks})
            return

        if path == "/api/terminal":
            cmd = str(body.get("command") or "").strip()
            if not cmd:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Command cannot be empty"})
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            ws = Path(STATE.config["workspace"]).resolve()
            backend_log("TERM", f"$ {cmd[:140]}")
            _CANCEL_EVENT.clear()
            res = _execute_tool_live("run_command", {"command": cmd, "timeout": 120}, ws, True, None, self._send_sse)
            self._send_sse({"type": "done", "result": res})
            return

        if path == "/api/tests/run":
            with _LOCK:
                ws = Path(STATE.config["workspace"]).resolve()
                req_files = body.get("files")
                files = [str(f) for f in req_files] if isinstance(req_files, list) and req_files else _discover_tests(ws)
            results = [_run_test_file(ws, f) for f in files]
            all_ok = bool(results) and all(r["ok"] for r in results)
            backend_log("TEST", f"Ran {len(results)} test file(s): {'PASS' if all_ok else 'FAIL'}")
            self._send_json(HTTPStatus.OK, {"ok": all_ok, "results": results})
            return

        if path == "/api/chat/stream":
            message = str(body.get("message") or "").strip()
            attachments = body.get("attachments") if isinstance(body.get("attachments"), list) else []
            mode = str(body.get("mode") or "direct")
            if not message and not attachments:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Message cannot be empty"})
                return
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            try:
                with _CHAT_LOCK:
                    res = STATE.handle_chat(
                        message or "Inspect the attached files.",
                        attachments=attachments,
                        emit=self._send_sse,
                        mode=mode,
                    )
                self._send_sse({"type": "result", "data": res})
            except Exception as exc:  # noqa: BLE001
                try:
                    self._send_sse({"type": "error", "error": str(exc)})
                except OSError:
                    pass
            return

        with _LOCK:
            try:
                if path == "/api/config":
                    is_loopback = self._is_loopback_client()
                    cfg = dict(STATE.config)
                    provider_changed = False
                    if is_loopback:
                        if "provider" in body and body["provider"] in {"gemini", "nvidia", "openai_compatible"}:
                            if body["provider"] != cfg["provider"]:
                                provider_changed = True
                            cfg["provider"] = body["provider"]
                        if "model" in body:
                            cfg["model"] = str(body["model"]).strip()
                        if "base_url" in body:
                            cfg["base_url"] = str(body["base_url"]).strip()
                        if "api_key" in body and str(body["api_key"]).strip():
                            if cfg["provider"] == "nvidia":
                                cfg["nvidia_api_key"] = str(body["api_key"]).strip()
                            else:
                                cfg["api_key"] = str(body["api_key"]).strip()
                        if body.get("clear_api_key"):
                            if cfg["provider"] == "nvidia":
                                cfg["nvidia_api_key"] = ""
                            else:
                                cfg["api_key"] = ""
                        if "search_provider" in body and body["search_provider"] in {"auto", "brave", "tavily", "serper"}:
                            cfg["search_provider"] = body["search_provider"]
                        if "search_api_key" in body and str(body["search_api_key"]).strip():
                            cfg["search_api_key"] = str(body["search_api_key"]).strip()
                        if body.get("clear_search_api_key"):
                            cfg["search_api_key"] = ""
                        if "workspace" in body:
                            ws = str(body["workspace"]).strip()
                            if ws:
                                ws_path = Path(ws).expanduser().resolve()
                                ws_path.mkdir(parents=True, exist_ok=True)
                                cfg["workspace"] = str(ws_path)
                        if "lock_to_workspace" in body:
                            cfg["lock_to_workspace"] = bool(body["lock_to_workspace"])
                        if "lan_mode" in body:
                            cfg["lan_mode"] = bool(body["lan_mode"])
                        if "access_pin" in body and str(body["access_pin"]).strip():
                            cfg["access_pin"] = str(body["access_pin"]).strip()
                        if body.get("regenerate_pin"):
                            cfg["access_pin"] = _generate_pin()
                        if "system_prompt" in body:
                            cfg["system_prompt"] = str(body["system_prompt"])
                    if "confirm_commands" in body:
                        cfg["confirm_commands"] = bool(body["confirm_commands"])
                    if "max_steps" in body:
                        raw_ms = body["max_steps"]
                        cfg["max_steps"] = 0 if raw_ms in ("", None) else max(0, int(raw_ms))
                    STATE.config = cfg
                    save_config(cfg)
                    if provider_changed:
                        STATE.reset()
                    self._send_json(HTTPStatus.OK, public_config(cfg, is_loopback=is_loopback))
                    return

                if path == "/api/memory":
                    ws = Path(STATE.config["workspace"]).resolve()
                    ws.mkdir(parents=True, exist_ok=True)
                    content = str(body.get("content") or "")
                    (ws / "RELAY.md").write_text(content, encoding="utf-8")
                    self._send_json(HTTPStatus.OK, {"ok": True, "bytes": len(content.encode("utf-8"))})
                    return

                if path == "/api/skills/save":
                    res = save_skill(STATE.config, str(body.get("name") or ""), str(body.get("content") or ""))
                    self._send_json(HTTPStatus.OK, {"ok": True, **res, "skills": list_skills(STATE.config)})
                    return

                if path == "/api/skills/delete":
                    delete_skill(STATE.config, str(body.get("name") or ""))
                    self._send_json(HTTPStatus.OK, {"ok": True, "skills": list_skills(STATE.config)})
                    return

                if path == "/api/schedules/add":
                    t = SCHEDULER.add_task(
                        str(body.get("name") or ""),
                        str(body.get("prompt") or ""),
                        str(body.get("schedule_type") or "daily"),
                        str(body.get("daily_time") or "09:00"),
                        int(body.get("interval_minutes") or 60),
                    )
                    self._send_json(HTTPStatus.OK, {"ok": True, "task": t, "schedules": SCHEDULER.list_tasks()})
                    return

                if path == "/api/schedules/toggle":
                    t = SCHEDULER.toggle_task(str(body.get("id") or ""), bool(body.get("enabled")))
                    self._send_json(HTTPStatus.OK, {"ok": True, "task": t, "schedules": SCHEDULER.list_tasks()})
                    return

                if path == "/api/schedules/delete":
                    SCHEDULER.delete_task(str(body.get("id") or ""))
                    self._send_json(HTTPStatus.OK, {"ok": True, "schedules": SCHEDULER.list_tasks()})
                    return

                if path == "/api/schedules/run":
                    tid = str(body.get("id") or "")
                    threading.Thread(target=SCHEDULER.run_now, args=(tid,), daemon=True).start()
                    self._send_json(HTTPStatus.OK, {"ok": True, "started": True})
                    return

                if path == "/api/git/init":
                    ws = Path(STATE.config["workspace"]).resolve()
                    self._send_json(HTTPStatus.OK, git_run(ws, ["init"]))
                    return

                if path == "/api/git/commit":
                    ws = Path(STATE.config["workspace"]).resolve()
                    msg = str(body.get("message") or "").strip() or "Relay 2.0 snapshot"
                    add_r = git_run(ws, ["add", "-A"])
                    if not add_r["ok"]:
                        self._send_json(HTTPStatus.BAD_REQUEST, add_r)
                        return
                    self._send_json(HTTPStatus.OK, git_run(ws, ["commit", "-m", msg]))
                    return

                if path == "/api/sessions/new":
                    STATE.new_session(save=False)
                    self._send_json(HTTPStatus.OK, {"sessions": STATE.list_sessions(), "current": STATE.snapshot()})
                    return

                if path == "/api/sessions/load":
                    snap = STATE.load_session(str(body.get("id") or "").strip())
                    self._send_json(HTTPStatus.OK, {"sessions": STATE.list_sessions(), "current": snap})
                    return

                if path == "/api/sessions/delete":
                    STATE.delete_session(str(body.get("id") or "").strip())
                    self._send_json(HTTPStatus.OK, {"sessions": STATE.list_sessions(), "current": STATE.snapshot()})
                    return

                if path == "/api/reset":
                    STATE.reset()
                    self._send_json(HTTPStatus.OK, {"ok": True, "session_id": STATE.session_id})
                    return

                if path == "/api/undo":
                    self._send_json(HTTPStatus.OK, apply_undo(str(body.get("undo_id") or "").strip()))
                    return

                if path == "/api/file/save":
                    rel_path = str(body.get("path") or "").strip()
                    content = str(body.get("content") or "")
                    ws = Path(STATE.config["workspace"]).resolve()
                    target = resolve_path(ws, rel_path, True)
                    old_text = target.read_text(encoding="utf-8", errors="replace") if target.is_file() else ""
                    undo_id = record_undo_snapshot(target, ws)
                    target.parent.mkdir(parents=True, exist_ok=True)
                    target.write_text(content, encoding="utf-8")
                    self._send_json(HTTPStatus.OK, {"ok": True, "path": target.relative_to(ws).as_posix(), "undo_id": undo_id, "diff": make_unified_diff(old_text, content, rel_path)})
                    return

                if path == "/api/file/delete":
                    rel_path = str(body.get("path") or "").strip()
                    ws = Path(STATE.config["workspace"]).resolve()
                    target = resolve_path(ws, rel_path, True)
                    if target == ws or not target.exists():
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid target path"})
                        return
                    if target.is_dir():
                        shutil.rmtree(target)
                        self._send_json(HTTPStatus.OK, {"ok": True, "deleted": "directory"})
                        return
                    undo_id = record_undo_snapshot(target, ws)
                    target.unlink()
                    self._send_json(HTTPStatus.OK, {"ok": True, "deleted": "file", "undo_id": undo_id})
                    return

                if path == "/api/upload":
                    raw_name = str(body.get("filename") or "").strip()
                    b64 = str(body.get("content_base64") or "")
                    if not raw_name:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Missing filename"})
                        return
                    safe_name = Path(raw_name.replace("\\", "/")).name
                    if not safe_name or safe_name in {".", ".."}:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Invalid filename"})
                        return
                    if "," in b64 and b64.startswith("data:"):
                        b64 = b64.split(",", 1)[1]
                    data = base64.b64decode(b64, validate=False)
                    if len(data) > 20 * 1024 * 1024:
                        self._send_json(HTTPStatus.REQUEST_ENTITY_TOO_LARGE, {"error": "File exceeds 20 MB limit"})
                        return
                    ws = Path(STATE.config["workspace"]).resolve()
                    (ws / "uploads").mkdir(parents=True, exist_ok=True)
                    dest = resolve_path(ws, f"uploads/{safe_name}", True)
                    dest.write_bytes(data)
                    self._send_json(HTTPStatus.OK, {"ok": True, "path": dest.relative_to(ws).as_posix(), "size": len(data)})
                    return

                if path == "/api/chat":
                    message = str(body.get("message") or "").strip()
                    attachments = body.get("attachments") if isinstance(body.get("attachments"), list) else []
                    mode = str(body.get("mode") or "direct")
                    if not message and not attachments:
                        self._send_json(HTTPStatus.BAD_REQUEST, {"error": "Message cannot be empty"})
                        return
                    self._send_json(HTTPStatus.OK, STATE.handle_chat(message or "Inspect the attached files.", attachments=attachments, mode=mode))
                    return

                if path == "/api/vv/uds":
                    raw_hex = str(body.get("hex") or "").strip()
                    self._send_json(HTTPStatus.OK, decode_uds(raw_hex))
                    return

                if path == "/api/vv/can":
                    self._send_json(
                        HTTPStatus.OK,
                        decode_can_signal(
                            str(body.get("hex") or ""),
                            int(body.get("start_bit") or 0),
                            int(body.get("length") or 8),
                            str(body.get("byte_order") or "intel"),
                            float(body.get("factor") or 1.0),
                            float(body.get("offset") or 0.0),
                            bool(body.get("signed")),
                        ),
                    )
                    return

                if path == "/api/vv/log":
                    rel = str(body.get("path") or "").strip()
                    ws = Path(STATE.config["workspace"]).resolve()
                    target = resolve_path(ws, rel, True)
                    if not target.is_file():
                        self._send_json(HTTPStatus.NOT_FOUND, {"error": "File not found"})
                        return
                    self._send_json(HTTPStatus.OK, analyze_log_file(target))
                    return

                if path == "/api/approve":
                    self._send_json(HTTPStatus.OK, STATE.handle_approval(str(body.get("id") or "").strip(), bool(body.get("approved"))))
                    return

                self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})
            except Exception as exc:  # noqa: BLE001
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})


def main() -> None:
    SCHEDULER.start()
    bind_host = "0.0.0.0" if STATE.config.get("lan_mode", True) else HOST
    server = ThreadingHTTPServer((bind_host, PORT), ExecutorHandler)
    scheme = "http"
    if _tls_enabled():
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(certfile=str(CERT_PATH), keyfile=str(KEY_PATH))
        server.socket = ctx.wrap_socket(server.socket, server_side=True)
        scheme = "https"
    print(f"Relay 2.0 running locally at {scheme}://{HOST}:{PORT}")
    if bind_host == "0.0.0.0":
        print(f"Mobile LAN URL: {scheme}://{get_lan_ip()}:{PORT} (PIN required)")
    print(f"Workspace: {STATE.config['workspace']}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")
    finally:
        SCHEDULER.stop()
        server.server_close()


if __name__ == "__main__":
    main()
