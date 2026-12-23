"""Agentic architecture pipeline for Relay 2.0 (stdlib only, zero pip deps).

Implements:
  1. Semantic Cache (cache.json, cosine token similarity)
  2. Local RAG & Episodic Session Store (chunked workspace + past sessions)
  3. Model Complexity Router (fast vs reasoning selection)
  4. Output Guardrails & Verification Gate (secret scan, JSON check, file existence)
  5. Minimal MCP stdio JSON-RPC 2.0 Client (mcp_servers.json)
"""

from __future__ import annotations

import json
import math
import re
import subprocess
import time
from collections import Counter
from pathlib import Path
from typing import Any

_STOP = {
    "the", "a", "an", "and", "or", "to", "of", "in", "on", "for", "with",
    "is", "it", "this", "that", "as", "at", "by", "from", "be", "are", "was",
    "can", "you", "me", "my", "your", "please", "do", "what", "how", "why",
}
_NO_CACHE_WORDS = {
    "create", "write", "edit", "delete", "remove", "run", "execute", "fix",
    "build", "generate", "update", "push", "commit", "search", "latest",
    "today", "now", "current", "restart", "install", "save", "upload",
}
_RAG_EXTS = {".py", ".md", ".txt", ".csv", ".can", ".json", ".html", ".yml", ".yaml", ".ini"}
_SECRET_PAT = re.compile(r"(AIza[0-9A-Za-z_\-]{20,}|nvapi-[0-9A-Za-z_\-]{20,}|sk-[0-9A-Za-z_\-]{20,}|ghp_[0-9A-Za-z]{20,})")
_COMPLEX_WORDS = {
    "architect", "architecture", "refactor", "debug", "simulator", "capl",
    "uds", "aspice", "iso", "hil", "dvp", "matrix", "pipeline", "security",
    "analyze", "compare", "design", "implement", "multi-step", "suite",
    "pytest", "unittest", "traceability", "report", "html", "dashboard",
}


def tokenize(text: str) -> list[str]:
    return [w for w in re.findall(r"[a-z0-9_]{2,}", text.lower()) if w not in _STOP]


def cosine_sim(a: str | Counter[str], b: str | Counter[str]) -> float:
    ca = a if isinstance(a, Counter) else Counter(tokenize(a))
    cb = b if isinstance(b, Counter) else Counter(tokenize(b))
    if not ca or not cb:
        return 0.0
    common = set(ca) & set(cb)
    num = sum(ca[k] * cb[k] for k in common)
    if num == 0:
        return 0.0
    den = math.sqrt(sum(v * v for v in ca.values())) * math.sqrt(sum(v * v for v in cb.values()))
    return num / den if den else 0.0


# ---------------------------------------------------------------------------
# 1. Semantic Cache (cache.json)
# ---------------------------------------------------------------------------
class SemanticCache:
    def __init__(self, path: Path, threshold: float = 0.88, max_entries: int = 100) -> None:
        self.path = path
        self.threshold = threshold
        self.max_entries = max_entries

    def _load(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
            return data if isinstance(data, list) else []
        except Exception:  # noqa: BLE001
            return []

    def _save(self, entries: list[dict[str, Any]]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(entries[-self.max_entries :], indent=2), encoding="utf-8")

    def is_cacheable(self, prompt: str, has_attachments: bool = False) -> bool:
        if has_attachments or len(prompt.strip()) < 10 or prompt.strip().startswith("/"):
            return False
        words = set(re.findall(r"[a-z]+", prompt.lower()))
        return not (words & _NO_CACHE_WORDS)

    def lookup(self, prompt: str, has_attachments: bool = False) -> dict[str, Any] | None:
        if not self.is_cacheable(prompt, has_attachments):
            return None
        p_vec = Counter(tokenize(prompt))
        if not p_vec:
            return None
        best: dict[str, Any] | None = None
        best_score = 0.0
        for entry in self._load():
            score = cosine_sim(p_vec, str(entry.get("prompt") or ""))
            if score >= self.threshold and score > best_score:
                best_score = score
                best = {**entry, "score": round(score, 3)}
        return best

    def store(self, prompt: str, reply: str, model: str = "", has_attachments: bool = False, had_tools: bool = False) -> None:
        if had_tools or not self.is_cacheable(prompt, has_attachments) or not reply.strip():
            return
        entries = self._load()
        entries.append({
            "prompt": prompt[:2000],
            "reply": reply[:8000],
            "model": model,
            "ts": int(time.time()),
        })
        self._save(entries)

    def stats(self) -> dict[str, Any]:
        entries = self._load()
        return {"entries": len(entries), "threshold": self.threshold}

    def clear(self) -> None:
        self._save([])


# ---------------------------------------------------------------------------
# 2. Local RAG & Episodic Session Store
# ---------------------------------------------------------------------------
def retrieve_rag_context(
    query: str,
    workspace: Path,
    sessions_dir: Path | None = None,
    top_k: int = 3,
    max_chunk_chars: int = 700,
) -> list[dict[str, Any]]:
    q_vec = Counter(tokenize(query))
    if not q_vec:
        return []
    candidates: list[tuple[float, dict[str, Any]]] = []

    if workspace.is_dir():
        for p in sorted(workspace.rglob("*")):
            if not p.is_file() or p.suffix.lower() not in _RAG_EXTS:
                continue
            if any(part in ("__pycache__", ".pytest_cache", ".git", "node_modules") for part in p.parts):
                continue
            try:
                if p.stat().st_size > 200_000:
                    continue
                text = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            rel = p.relative_to(workspace).as_posix()
            # Chunk into overlapping windows
            for start in range(0, min(len(text), 4000), 600):
                chunk = text[start : start + max_chunk_chars].strip()
                if len(chunk) < 25:
                    continue
                score = cosine_sim(q_vec, f"{rel} {chunk}")
                if score >= 0.14:
                    candidates.append((score, {"source": rel, "kind": "workspace", "score": round(score, 3), "snippet": chunk}))

    if sessions_dir and sessions_dir.is_dir():
        for sp in sorted(sessions_dir.glob("*.json"), key=lambda x: x.stat().st_mtime, reverse=True)[:10]:
            try:
                data = json.loads(sp.read_text(encoding="utf-8"))
                title = str(data.get("title") or "")
                last_agent = next((str(i.get("text") or "") for i in reversed(data.get("ui_log") or []) if i.get("type") == "agent"), "")
                blob = f"{title}\n{last_agent[:500]}".strip()
                if len(blob) < 20:
                    continue
                score = cosine_sim(q_vec, blob)
                if score >= 0.22:
                    candidates.append((score, {"source": sp.stem, "kind": "session", "score": round(score, 3), "snippet": blob[:max_chunk_chars]}))
            except Exception:  # noqa: BLE001
                continue

    candidates.sort(key=lambda x: x[0], reverse=True)
    seen: set[str] = set()
    picked: list[dict[str, Any]] = []
    for _, item in candidates:
        key = f"{item['source']}:{item['snippet'][:40]}"
        if key in seen:
            continue
        seen.add(key)
        picked.append(item)
        if len(picked) >= top_k:
            break
    return picked


def format_rag_prompt(hits: list[dict[str, Any]]) -> str:
    if not hits:
        return ""
    blocks = [f"[{h['kind']}: {h['source']} | sim={h['score']}]\n{h['snippet']}" for h in hits]
    return "# Retrieved RAG & Episodic Context\n" + "\n\n".join(blocks)


# ---------------------------------------------------------------------------
# 3. Model Complexity Router
# ---------------------------------------------------------------------------
def classify_complexity(prompt: str, has_attachments: bool = False) -> tuple[str, int]:
    """Return ('fast' | 'reasoning', score)."""
    p = prompt.strip()
    low = p.lower()
    score = 0
    if len(p) > 260:
        score += 2
    elif len(p) > 120:
        score += 1
    if "```" in p or "\n" in p and len(p.splitlines()) >= 4:
        score += 2
    if has_attachments:
        score += 1
    words = set(re.findall(r"[a-z0-9\-]+", low))
    hits = len(words & _COMPLEX_WORDS)
    score += min(3, hits)
    return ("reasoning" if score >= 3 else "fast"), score


def route_model_config(
    cfg: dict[str, Any],
    prompt: str,
    has_attachments: bool = False,
    enabled: bool = True,
) -> tuple[dict[str, Any], str, str]:
    """Choose fast (Gemini Flash Lite) or reasoning (NVIDIA Nemotron) when both keys exist."""
    cur_provider = str(cfg.get("provider") or "gemini")
    cur_model = str(cfg.get("model") or "")
    tier, score = classify_complexity(prompt, has_attachments)
    if not enabled:
        return cfg, tier, f"fixed ({cur_provider}/{cur_model})"

    gem_key = str(cfg.get("api_key") or "").strip()
    nv_key = str(cfg.get("nvidia_api_key") or "").strip()
    if gem_key and nv_key:
        if tier == "fast":
            routed = {**cfg, "provider": "gemini", "model": "gemini-3.5-flash-lite"}
            return routed, tier, f"fast (score {score}) -> gemini/gemini-3.5-flash-lite"
        routed = {**cfg, "provider": "nvidia", "model": "nvidia/nemotron-3.5-lightning-30b-a3b"}
        return routed, tier, f"reasoning (score {score}) -> nvidia/nemotron-3.5-lightning-30b-a3b"

    return cfg, tier, f"{tier} (score {score}) -> {cur_provider}/{cur_model}"


# ---------------------------------------------------------------------------
# 4. Output Guardrails & Verification Gate
# ---------------------------------------------------------------------------
def verify_output(reply: str, workspace: Path | None = None, tool_events: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    """Scan output for secret leaks, invalid JSON code blocks, and ungrounded file claims."""
    issues: list[str] = []
    sanitized = str(reply or "")

    # 1. Secret leak scan & redaction
    if _SECRET_PAT.search(sanitized):
        sanitized = _SECRET_PAT.sub("[REDACTED_SECRET]", sanitized)
        issues.append("Detected and redacted API-key-like secret pattern in output.")

    # 2. Validate JSON fenced code blocks
    for m in re.finditer(r"```json\s*([\s\S]*?)```", sanitized, flags=re.IGNORECASE):
        raw = m.group(1).strip()
        if raw and not raw.startswith("//") and "..." not in raw:
            try:
                json.loads(raw)
            except json.JSONDecodeError as exc:
                issues.append(f"Invalid JSON block ({exc.msg} at line {exc.lineno}).")

    # 3. Check explicit 'saved/created <path>' claims when workspace is provided
    if workspace and workspace.is_dir() and tool_events is not None:
        written = {
            str((e.get("args") or {}).get("path") or "").replace("\\", "/").lstrip("./")
            for e in tool_events
            if e.get("tool") in ("write_file", "edit_file") and (e.get("result") or {}).get("ok", True)
        }
        if written:
            for rel in sorted(written):
                if rel and not (workspace / rel).exists():
                    issues.append(f"Claimed written file missing on disk: {rel}")

    return {"ok": len(issues) == 0, "issues": issues, "sanitized": sanitized}


# ---------------------------------------------------------------------------
# 5. Minimal MCP stdio JSON-RPC 2.0 Client (mcp_servers.json)
# ---------------------------------------------------------------------------
def load_mcp_servers(path: Path) -> dict[str, Any]:
    default = {"servers": []}
    if not path.is_file():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(default, indent=2), encoding="utf-8")
        return default
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else default
    except Exception:  # noqa: BLE001
        return default


def mcp_call_stdio(command: list[str], method: str, params: dict[str, Any] | None = None, timeout: int = 15) -> dict[str, Any]:
    """Perform initialize + single JSON-RPC 2.0 request over stdio against an MCP server."""
    if not command:
        return {"ok": False, "error": "Empty MCP server command"}
    try:
        proc = subprocess.Popen(
            command,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"Failed to start MCP server: {exc}"}

    try:
        assert proc.stdin is not None and proc.stdout is not None
        init_req = {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "relay-2.0", "version": "2.0"}}}
        req = {"jsonrpc": "2.0", "id": 2, "method": method, "params": params or {}}
        payload = json.dumps(init_req) + "\n" + json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n" + json.dumps(req) + "\n"
        out, err = proc.communicate(input=payload, timeout=timeout)
        last_resp = None
        for line in (out or "").splitlines():
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                msg = json.loads(line)
                if msg.get("id") == 2:
                    last_resp = msg
            except json.JSONDecodeError:
                continue
        if last_resp is None:
            return {"ok": False, "error": f"No JSON-RPC response for {method}. stderr={str(err)[:300]}"}
        if "error" in last_resp:
            return {"ok": False, "error": str(last_resp["error"])}
        return {"ok": True, "result": last_resp.get("result")}
    except subprocess.TimeoutExpired:
        proc.kill()
        return {"ok": False, "error": f"MCP server timed out after {timeout}s"}
    except Exception as exc:  # noqa: BLE001
        proc.kill()
        return {"ok": False, "error": str(exc)}
