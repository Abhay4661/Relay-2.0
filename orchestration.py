"""Claude-Code-style orchestration layers for Relay 2.0 (stdlib only).

Covers:
  1. Instruction hierarchy (global -> workspace -> subfolder RELAY.md)
  2. Layered permissions policy engine (permissions.json: allow / ask / deny)
  3. Lifecycle hooks (hooks.json: session_start, pre_tool, post_write, on_stop)
  4. External custom tool / plugin registry (plugins.json: CLI & HTTP tools)
  5. Context compaction (/compact & auto-compaction summary)
  6. Persistent per-session task memory helpers
"""

from __future__ import annotations

import fnmatch
import json
import subprocess
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from tools import _is_public_url

DEFAULT_PERMISSIONS: dict[str, Any] = {
    "deny": [
        "run_command:*format c:*",
        "run_command:*rm -rf /*",
        "run_command:*Remove-Item*C:\\*",
        "run_command:*shutdown*",
    ],
    "ask": [
        "delete_file:*",
        "run_command:*Remove-Item*",
        "run_command:*del /s*",
    ],
    "allow": [
        "list_directory:*",
        "read_file:*",
        "web_search:*",
        "fetch_url:*",
        "write_file:*",
        "edit_file:*",
        "run_command:python*",
        "run_command:pytest*",
        "run_command:node*",
        "run_command:git*",
    ],
}

DEFAULT_HOOKS: dict[str, Any] = {
    "session_start": [],
    "pre_tool": [],
    "post_write": [
        {
            "name": "python_syntax_check",
            "match": "*.py",
            "command": f"{sys.executable} -m py_compile {{path}}",
            "enabled": True,
        }
    ],
    "on_stop": [],
}

DEFAULT_PLUGINS: dict[str, Any] = {"tools": []}


def _ensure_json(path: Path, default: dict[str, Any]) -> dict[str, Any]:
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(default, indent=2), encoding="utf-8")
        return json.loads(json.dumps(default))
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception:  # noqa: BLE001
        pass
    return json.loads(json.dumps(default))


def save_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


# ---------------------------------------------------------------------------
# 1. Instruction Hierarchy (global -> workspace -> subfolder RELAY.md)
# ---------------------------------------------------------------------------
def load_instruction_hierarchy(base_dir: Path, workspace: Path, rel_paths: list[str] | None = None) -> str:
    sections: list[str] = []
    seen: set[Path] = set()

    def _add(label: str, path: Path) -> None:
        rp = path.resolve()
        if rp in seen or not rp.is_file():
            return
        seen.add(rp)
        text = rp.read_text(encoding="utf-8", errors="replace").strip()
        if text:
            sections.append(f"[{label}: {rp.name}]\n{text[:4000]}")

    _add("Global Memory", base_dir / "RELAY.md")
    ws_resolved = workspace.resolve()
    _add("Workspace Memory", ws_resolved / "RELAY.md")

    for rel in rel_paths or []:
        rel_clean = str(rel).strip().lstrip("/\\")
        if not rel_clean:
            continue
        candidate = (ws_resolved / rel_clean).resolve()
        try:
            candidate.relative_to(ws_resolved)
        except ValueError:
            continue
        cur = candidate if candidate.is_dir() else candidate.parent
        chain: list[Path] = []
        while cur != ws_resolved and cur != cur.parent:
            chain.append(cur)
            cur = cur.parent
        for folder in reversed(chain):
            _add(f"Folder Memory ({folder.relative_to(ws_resolved).as_posix()})", folder / "RELAY.md")

    return "\n\n".join(sections)


# ---------------------------------------------------------------------------
# 2. Layered Permissions Policy Engine (deny > ask > allow > fallback)
# ---------------------------------------------------------------------------
def load_permissions(perms_path: Path) -> dict[str, Any]:
    return _ensure_json(perms_path, DEFAULT_PERMISSIONS)


def _rule_target(tool_name: str, args: dict[str, Any]) -> str:
    if tool_name == "run_command":
        return str(args.get("command") or "")
    for key in ("path", "url", "query"):
        if args.get(key) is not None:
            return str(args.get(key))
    return json.dumps(args, sort_keys=True)


def _matches_rule(rule: str, tool_name: str, target: str) -> bool:
    r = str(rule).strip()
    if not r:
        return False
    if ":" in r:
        r_tool, r_pat = r.split(":", 1)
        if r_tool.strip() not in ("*", tool_name):
            return False
        pat = r_pat.strip().lower()
        return fnmatch.fnmatch(target.lower(), pat) or pat in target.lower()
    return r in ("*", tool_name)


def evaluate_permission(
    tool_name: str,
    args: dict[str, Any],
    perms: dict[str, Any],
    confirm_commands_fallback: bool,
) -> str:
    """Return 'allow', 'ask', or 'deny'."""
    target = _rule_target(tool_name, args or {})
    for rule in perms.get("deny") or []:
        if _matches_rule(str(rule), tool_name, target):
            return "deny"
    for rule in perms.get("ask") or []:
        if _matches_rule(str(rule), tool_name, target):
            return "ask"
    for rule in perms.get("allow") or []:
        if _matches_rule(str(rule), tool_name, target):
            return "allow"
    if tool_name in ("run_command", "delete_file") and confirm_commands_fallback:
        return "ask"
    return "allow"


# ---------------------------------------------------------------------------
# 3. Lifecycle Hooks (session_start, pre_tool, post_write, on_stop)
# ---------------------------------------------------------------------------
def load_hooks(hooks_path: Path) -> dict[str, Any]:
    return _ensure_json(hooks_path, DEFAULT_HOOKS)


def run_hooks(
    event: str,
    hooks_cfg: dict[str, Any],
    workspace: Path,
    context: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    ctx = context or {}
    rel_path = str(ctx.get("path") or "")
    tool_name = str(ctx.get("tool") or "")
    results: list[dict[str, Any]] = []
    for hook in hooks_cfg.get(event) or []:
        if not isinstance(hook, dict) or not hook.get("enabled", True):
            continue
        match = str(hook.get("match") or "*").strip()
        subject = rel_path or tool_name or event
        if match and match != "*":
            name_only = Path(rel_path).name if rel_path else subject
            if not (fnmatch.fnmatch(subject, match) or fnmatch.fnmatch(name_only, match)):
                continue
        cmd_tpl = str(hook.get("command") or "").strip()
        if not cmd_tpl:
            continue
        safe_path = f'"{workspace / rel_path}"' if rel_path else ""
        cmd = (
            cmd_tpl.replace("{path}", safe_path)
            .replace("{rel_path}", rel_path)
            .replace("{tool}", tool_name)
            .replace("{event}", event)
        )
        try:
            proc = subprocess.run(
                cmd,
                shell=True,
                cwd=str(workspace),
                capture_output=True,
                text=True,
                timeout=20,
            )
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[:2000]
            results.append({
                "name": str(hook.get("name") or event),
                "event": event,
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "output": out,
            })
        except Exception as exc:  # noqa: BLE001
            results.append({
                "name": str(hook.get("name") or event),
                "event": event,
                "ok": False,
                "exit_code": -1,
                "output": str(exc)[:500],
            })
    return results


# ---------------------------------------------------------------------------
# 4. External Custom Tool / Plugin Registry (MCP-style JSON)
# ---------------------------------------------------------------------------
def load_plugins(plugins_path: Path) -> dict[str, Any]:
    return _ensure_json(plugins_path, DEFAULT_PLUGINS)


def custom_tool_specs(plugins_cfg: dict[str, Any]) -> list[dict[str, Any]]:
    specs: list[dict[str, Any]] = []
    for t in plugins_cfg.get("tools") or []:
        if not isinstance(t, dict) or not t.get("enabled", True):
            continue
        name = str(t.get("name") or "").strip()
        if not name:
            continue
        params = t.get("parameters") if isinstance(t.get("parameters"), dict) else {
            "type": "OBJECT",
            "properties": {"input": {"type": "STRING", "description": "Input value"}},
        }
        specs.append({
            "name": f"plugin_{name}" if not name.startswith("plugin_") else name,
            "description": str(t.get("description") or f"Custom plugin tool {name}"),
            "parameters": params,
            "_raw": t,
        })
    return specs


def execute_custom_tool(spec_name: str, args: dict[str, Any], plugins_cfg: dict[str, Any], workspace: Path) -> dict[str, Any] | None:
    for spec in custom_tool_specs(plugins_cfg):
        if spec["name"] != spec_name:
            continue
        raw = spec["_raw"]
        kind = str(raw.get("type") or "cli").lower()
        if kind == "http":
            url = str(raw.get("url") or "").strip()
            for k, v in (args or {}).items():
                url = url.replace("{" + str(k) + "}", str(v))
            if not _is_public_url(url):
                return {"ok": False, "error": f"Blocked non-public plugin URL: {url}"}
            method = str(raw.get("method") or "GET").upper()
            body = json.dumps(args).encode("utf-8") if method in ("POST", "PUT", "PATCH") else None
            headers = {"Content-Type": "application/json", "User-Agent": "Relay-2.0"}
            headers.update({str(k): str(v) for k, v in (raw.get("headers") or {}).items()})
            req = urllib.request.Request(url, data=body, headers=headers, method=method)
            try:
                with urllib.request.urlopen(req, timeout=20) as resp:
                    txt = resp.read().decode("utf-8", errors="replace")[:8000]
                return {"ok": True, "status": resp.status, "output": txt}
            except urllib.error.HTTPError as exc:
                return {"ok": False, "error": f"HTTP {exc.code}: {exc.reason}"}
            except Exception as exc:  # noqa: BLE001
                return {"ok": False, "error": str(exc)}
        # CLI plugin
        cmd = str(raw.get("command") or "").strip()
        if not cmd:
            return {"ok": False, "error": "Plugin missing command"}
        for k, v in (args or {}).items():
            cmd = cmd.replace("{" + str(k) + "}", str(v))
        try:
            proc = subprocess.run(cmd, shell=True, cwd=str(workspace), capture_output=True, text=True, timeout=30)
            out = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()[:8000]
            return {"ok": proc.returncode == 0, "exit_code": proc.returncode, "output": out}
        except Exception as exc:  # noqa: BLE001
            return {"ok": False, "error": str(exc)}
    return None


# ---------------------------------------------------------------------------
# 5. Context Compaction (/compact & auto-compaction)
# ---------------------------------------------------------------------------
def estimate_history_chars(gemini_history: list[dict[str, Any]], openai_history: list[dict[str, Any]]) -> int:
    return len(json.dumps(gemini_history, ensure_ascii=False)) + len(json.dumps(openai_history, ensure_ascii=False))


def build_compact_summary(ui_log: list[dict[str, Any]], max_items: int = 40) -> str:
    lines: list[str] = []
    for item in ui_log[-max_items:]:
        t = item.get("type")
        if t == "user":
            txt = " ".join(str(item.get("text") or "").split())[:180]
            lines.append(f"- User: {txt}")
        elif t == "agent":
            txt = " ".join(str(item.get("text") or "").split())[:200]
            lines.append(f"- Agent: {txt}")
        elif t == "tool":
            ev = item.get("event") or {}
            res = ev.get("result") or {}
            args = ev.get("args") or {}
            target = args.get("path") or args.get("command") or args.get("query") or ""
            status = "OK" if res.get("ok", True) else f"ERR:{str(res.get('error',''))[:60]}"
            lines.append(f"- Tool {ev.get('tool')} ({str(target)[:80]}) -> {status}")
    return "\n".join(lines[-28:]) or "(no prior turns)"


def compact_histories(
    gemini_history: list[dict[str, Any]],
    openai_history: list[dict[str, Any]],
    ui_log: list[dict[str, Any]],
    keep_last: int = 4,
) -> dict[str, Any]:
    before_chars = estimate_history_chars(gemini_history, openai_history)
    summary = build_compact_summary(ui_log)
    marker = f"[Compacted Session Summary]\n{summary}"

    if len(gemini_history) > keep_last:
        tail_g = gemini_history[-keep_last:]
        gemini_history[:] = [
            {"role": "user", "parts": [{"text": marker}]},
            {"role": "model", "parts": [{"text": "Context compacted. Continuing from the summary above."}]},
            *tail_g,
        ]
    if len(openai_history) > keep_last:
        tail_o = openai_history[-keep_last:]
        openai_history[:] = [
            {"role": "user", "content": marker},
            {"role": "assistant", "content": "Context compacted. Continuing from the summary above."},
            *tail_o,
        ]

    after_chars = estimate_history_chars(gemini_history, openai_history)
    return {
        "ok": True,
        "summary": summary,
        "before_chars": before_chars,
        "after_chars": after_chars,
        "saved_chars": max(0, before_chars - after_chars),
    }


# ---------------------------------------------------------------------------
# 6. Persistent Task Memory Checklist
# ---------------------------------------------------------------------------
def normalize_tasks(raw: Any) -> list[dict[str, str]]:
    out: list[dict[str, str]] = []
    if not isinstance(raw, list):
        return out
    for idx, t in enumerate(raw):
        if isinstance(t, str):
            title = t.strip()
            if title:
                out.append({"id": f"t-{idx+1}", "title": title, "status": "pending"})
        elif isinstance(t, dict):
            title = str(t.get("title") or "").strip()
            if not title:
                continue
            status = str(t.get("status") or "pending").lower()
            if status not in ("pending", "in_progress", "done"):
                status = "pending"
            out.append({"id": str(t.get("id") or f"t-{idx+1}"), "title": title, "status": status})
    return out


def format_tasks_prompt(tasks: list[dict[str, str]]) -> str:
    if not tasks:
        return ""
    lines = [f"- [{t['status']}] {t['title']}" for t in tasks]
    return "[Session Task Memory]\n" + "\n".join(lines)
