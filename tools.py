"""Local + web + document tools for Relay 2.0 (Python standard library only)."""

from __future__ import annotations

import difflib
import html
import html.parser
import ipaddress
import json
import os
import platform
import re
import secrets
import shutil
import socket
import subprocess
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any


MAX_OUTPUT_CHARS = 12000
MAX_UNDO_ITEMS = 60

_UNDO_STACK: dict[str, dict[str, Any]] = {}
_UNDO_ORDER: list[str] = []


def _truncate(text: str, limit: int = MAX_OUTPUT_CHARS) -> str:
    if len(text) <= limit:
        return text
    return text[:limit] + f"\n... [truncated {len(text) - limit} chars]"


def resolve_path(workspace: Path, raw_path: str, lock_to_workspace: bool = True) -> Path:
    """Resolve a path relative to the workspace, optionally enforcing workspace containment."""
    ws = workspace.resolve()
    candidate = Path(raw_path).expanduser()
    resolved = candidate.resolve() if candidate.is_absolute() else (ws / candidate).resolve()
    if lock_to_workspace:
        try:
            resolved.relative_to(ws)
        except ValueError as exc:
            raise ValueError(f"Path '{raw_path}' is outside the configured workspace: {ws}") from exc
    return resolved


def record_undo_snapshot(target: Path, workspace: Path) -> str:
    """Snapshot a file's prior contents so a change can be reverted in one click."""
    ws = workspace.resolve()
    try:
        rel = target.resolve().relative_to(ws).as_posix()
    except ValueError:
        rel = str(target.resolve())

    undo_id = secrets.token_hex(6)
    existed = target.exists() and target.is_file()
    raw_bytes: bytes | None = None
    if existed:
        try:
            if target.stat().st_size <= 2 * 1024 * 1024:
                raw_bytes = target.read_bytes()
        except OSError:
            raw_bytes = None
    _UNDO_STACK[undo_id] = {
        "path": str(target.resolve()),
        "rel_path": rel,
        "existed": existed,
        "bytes": raw_bytes,
    }
    _UNDO_ORDER.append(undo_id)
    while len(_UNDO_ORDER) > MAX_UNDO_ITEMS:
        old = _UNDO_ORDER.pop(0)
        _UNDO_STACK.pop(old, None)
    return undo_id


def apply_undo(undo_id: str) -> dict[str, Any]:
    snap = _UNDO_STACK.pop(undo_id, None)
    if not snap:
        return {"ok": False, "error": "Undo snapshot not found or expired."}
    if undo_id in _UNDO_ORDER:
        _UNDO_ORDER.remove(undo_id)
    target = Path(snap["path"])
    try:
        if not snap["existed"]:
            if target.exists() and target.is_file():
                target.unlink()
            return {"ok": True, "action": "deleted_created_file", "path": snap["rel_path"]}
        if snap["bytes"] is None:
            return {"ok": False, "error": "Snapshot data unavailable (file was too large)."}
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(snap["bytes"])
        return {"ok": True, "action": "restored", "path": snap["rel_path"]}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def make_unified_diff(old_text: str, new_text: str, label: str, max_lines: int = 120) -> str:
    diff_lines = list(
        difflib.unified_diff(
            old_text.splitlines(),
            new_text.splitlines(),
            fromfile=f"a/{label}",
            tofile=f"b/{label}",
            lineterm="",
        )
    )
    if len(diff_lines) > max_lines:
        return "\n".join(diff_lines[:max_lines]) + f"\n... ({len(diff_lines) - max_lines} more diff lines)"
    return "\n".join(diff_lines)


def extract_office_text(path: Path, limit: int = 20000) -> str:
    """Extract plain text from .docx, .xlsx, and .pptx using Python stdlib only."""
    ext = path.suffix.lower()
    if ext not in {".docx", ".xlsx", ".pptx"}:
        return ""
    try:
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            parts: list[str] = []

            if ext == ".docx" and "word/document.xml" in names:
                root = ET.fromstring(zf.read("word/document.xml"))
                for elem in root.iter():
                    tag = elem.tag.split("}")[-1]
                    if tag == "t" and elem.text:
                        parts.append(elem.text)
                    elif tag in {"p", "br"}:
                        parts.append("\n")

            elif ext == ".xlsx":
                shared: list[str] = []
                if "xl/sharedStrings.xml" in names:
                    ss_root = ET.fromstring(zf.read("xl/sharedStrings.xml"))
                    for si in ss_root.iter():
                        if si.tag.split("}")[-1] == "si":
                            txt = "".join(t.text or "" for t in si.iter() if t.tag.split("}")[-1] == "t")
                            shared.append(txt)
                sheet_names = sorted(n for n in names if re.match(r"xl/worksheets/sheet\d+\.xml$", n))
                for sname in sheet_names[:5]:
                    parts.append(f"\n[{Path(sname).stem}]\n")
                    sroot = ET.fromstring(zf.read(sname))
                    for row in sroot.iter():
                        if row.tag.split("}")[-1] != "row":
                            continue
                        vals: list[str] = []
                        for c in row:
                            if c.tag.split("}")[-1] != "c":
                                continue
                            ctype = c.attrib.get("t", "")
                            v_el = next((ch for ch in c if ch.tag.split("}")[-1] == "v"), None)
                            if v_el is None or v_el.text is None:
                                vals.append("")
                            elif ctype == "s":
                                idx = int(v_el.text)
                                vals.append(shared[idx] if 0 <= idx < len(shared) else v_el.text)
                            else:
                                vals.append(v_el.text)
                        if any(vals):
                            parts.append(" | ".join(vals) + "\n")

            elif ext == ".pptx":
                slide_names = sorted(n for n in names if re.match(r"ppt/slides/slide\d+\.xml$", n))
                for sname in slide_names[:40]:
                    parts.append(f"\n[{Path(sname).stem}]\n")
                    root = ET.fromstring(zf.read(sname))
                    for elem in root.iter():
                        tag = elem.tag.split("}")[-1]
                        if tag == "t" and elem.text:
                            parts.append(elem.text + " ")
                        elif tag == "p":
                            parts.append("\n")

            text = "".join(parts).strip()
            return _truncate(text, limit)
    except Exception as exc:  # noqa: BLE001
        return f"[Could not parse {path.name}: {exc}]"


class _HTMLTextExtractor(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self._skip = 0
        self.chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        if tag in {"script", "style", "noscript", "svg"}:
            self._skip += 1
        elif tag in {"p", "br", "div", "li", "h1", "h2", "h3", "h4", "tr"} and not self._skip:
            self.chunks.append("\n")

    def handle_endtag(self, tag: str) -> None:
        if tag in {"script", "style", "noscript", "svg"} and self._skip > 0:
            self._skip -= 1

    def handle_data(self, data: str) -> None:
        if not self._skip:
            s = data.strip()
            if s:
                self.chunks.append(s + " ")


class _DDGResultParser(html.parser.HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.results: list[dict[str, str]] = []
        self._in_link = False
        self._in_snippet = False
        self._cur_href = ""
        self._cur_title: list[str] = []
        self._cur_snippet: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        ad = dict(attrs)
        cls = ad.get("class") or ""
        if tag == "a" and ("result__a" in cls or "result-link" in cls):
            self._in_link = True
            self._cur_href = ad.get("href") or ""
            self._cur_title = []
        elif ("result__snippet" in cls or "result-snippet" in cls) and self.results:
            self._in_snippet = True
            self._cur_snippet = []

    def handle_endtag(self, tag: str) -> None:
        if tag == "a" and self._in_link:
            self._in_link = False
            title = " ".join("".join(self._cur_title).split())
            url = self._cur_href
            if "uddg=" in url:
                parsed = urllib.parse.parse_qs(urllib.parse.urlparse(url).query)
                if parsed.get("uddg"):
                    url = parsed["uddg"][0]
            if title and url.startswith(("http://", "https://")):
                self.results.append({"title": title, "url": url, "snippet": ""})
        elif self._in_snippet and tag in {"a", "div", "td", "span"}:
            self._in_snippet = False
            if self.results:
                self.results[-1]["snippet"] = " ".join("".join(self._cur_snippet).split())

    def handle_data(self, data: str) -> None:
        if self._in_link:
            self._cur_title.append(data)
        elif self._in_snippet:
            self._cur_snippet.append(data)


def _is_public_url(url: str) -> bool:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host in {"localhost", "127.0.0.1", "::1"}:
        return False
    try:
        ip = ipaddress.ip_address(host)
        return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
    except ValueError:
        try:
            resolved = socket.getaddrinfo(host, None)[0][4][0]
            ip = ipaddress.ip_address(resolved)
            return not (ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved)
        except OSError:
            return True


def gemini_grounded_search(query: str, api_key: str, model: str = "gemini-3.5-flash-lite") -> dict[str, Any]:
    """Use Gemini's native Google Search grounding (separate call from function tools)."""
    url = f"https://generativelanguage.googleapis.com/v1beta/models/{urllib.parse.quote(model, safe='.-_')}:generateContent"
    payload = {
        "contents": [{"role": "user", "parts": [{"text": f"Search the web and give concise factual bullet points with key dates/facts for: {query}"}]}],
        "tools": [{"google_search": {}}],
    }
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "x-goog-api-key": api_key},
        method="POST",
    )
    data = json.loads(urllib.request.urlopen(req, timeout=20).read().decode("utf-8", errors="replace"))
    candidates = data.get("candidates") or []
    if not candidates:
        raise RuntimeError("No grounding candidates returned.")
    cand = candidates[0]
    parts = (cand.get("content") or {}).get("parts") or []
    summary = "\n".join(str(p.get("text") or "") for p in parts if not p.get("thought")).strip()
    chunks = (cand.get("groundingMetadata") or {}).get("groundingChunks") or []
    results = []
    for ch in chunks[:8]:
        web = ch.get("web") or {}
        if web.get("uri"):
            results.append(
                {
                    "title": str(web.get("title") or web["uri"]),
                    "url": str(web["uri"]),
                    "snippet": "",
                    "source": "google_grounding",
                }
            )
    return {"ok": True, "query": query, "source": "google_grounding", "summary": _truncate(summary, 3000), "results": results}


def _brave_search(query: str, api_key: str, limit: int) -> dict[str, Any]:
    url = f"https://api.search.brave.com/res/v1/web/search?q={urllib.parse.quote_plus(query)}&count={limit}"
    req = urllib.request.Request(
        url,
        headers={"Accept": "application/json", "X-Subscription-Token": api_key, "User-Agent": "Relay2/2.0"},
    )
    data = json.loads(urllib.request.urlopen(req, timeout=15).read().decode("utf-8", errors="replace"))
    results = []
    for item in ((data.get("web") or {}).get("results") or [])[:limit]:
        results.append(
            {
                "title": str(item.get("title") or ""),
                "url": str(item.get("url") or ""),
                "snippet": str(item.get("description") or "")[:350],
                "source": "brave",
            }
        )
    return {"ok": True, "query": query, "source": "brave", "results": results}


def _tavily_search(query: str, api_key: str, limit: int) -> dict[str, Any]:
    payload = {"api_key": api_key, "query": query, "max_results": limit, "include_answer": True}
    req = urllib.request.Request(
        "https://api.tavily.com/search",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    data = json.loads(urllib.request.urlopen(req, timeout=15).read().decode("utf-8", errors="replace"))
    results = []
    for item in (data.get("results") or [])[:limit]:
        results.append(
            {
                "title": str(item.get("title") or ""),
                "url": str(item.get("url") or ""),
                "snippet": str(item.get("content") or "")[:350],
                "source": "tavily",
            }
        )
    out: dict[str, Any] = {"ok": True, "query": query, "source": "tavily", "results": results}
    if data.get("answer"):
        out["summary"] = _truncate(str(data["answer"]), 2000)
    return out


def _serper_search(query: str, api_key: str, limit: int) -> dict[str, Any]:
    payload = {"q": query, "num": limit}
    req = urllib.request.Request(
        "https://google.serper.dev/search",
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", "X-API-KEY": api_key},
        method="POST",
    )
    data = json.loads(urllib.request.urlopen(req, timeout=15).read().decode("utf-8", errors="replace"))
    results = []
    for item in (data.get("organic") or [])[:limit]:
        results.append(
            {
                "title": str(item.get("title") or ""),
                "url": str(item.get("link") or ""),
                "snippet": str(item.get("snippet") or "")[:350],
                "source": "serper",
            }
        )
    return {"ok": True, "query": query, "source": "serper", "results": results}


def git_run(workspace: Path, args: list[str], timeout: int = 20) -> dict[str, Any]:
    """Run a git command inside the workspace directory safely."""
    ws = workspace.resolve()
    ws.mkdir(parents=True, exist_ok=True)
    try:
        proc = subprocess.run(
            ["git"] + args,
            cwd=str(ws),
            capture_output=True,
            text=True,
            timeout=timeout,
            env=os.environ.copy(),
        )
        return {
            "ok": proc.returncode == 0,
            "exit_code": proc.returncode,
            "stdout": _truncate(proc.stdout or "", 20000),
            "stderr": _truncate(proc.stderr or "", 4000),
        }
    except FileNotFoundError:
        return {"ok": False, "error": "git is not installed or not on PATH."}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}


def web_search(query: str, max_results: int = 6, context: dict[str, Any] | None = None) -> dict[str, Any]:
    """Try configured search API (Brave/Tavily/Serper), then Gemini grounding, then keyless public APIs."""
    q = query.strip()
    if not q:
        return {"ok": False, "error": "query cannot be empty"}
    limit = max(1, min(10, int(max_results or 6)))
    headers = {"User-Agent": "Relay2/2.0 (local desktop assistant)"}
    grounding_note = ""

    # -1. Optional dedicated search provider key (Brave / Tavily / Serper)
    if context:
        sp = str(context.get("search_provider") or "auto").lower()
        skey = str(context.get("search_api_key") or "").strip()
        if skey and sp in {"brave", "tavily", "serper"}:
            try:
                if sp == "brave":
                    res = _brave_search(q, skey, limit)
                elif sp == "tavily":
                    res = _tavily_search(q, skey, limit)
                else:
                    res = _serper_search(q, skey, limit)
                if res.get("results") or res.get("summary"):
                    return res
            except Exception as exc:  # noqa: BLE001
                grounding_note = f"{sp} search failed ({exc}); fell back."

    # 0. Gemini native Google Search grounding (uses existing Gemini API key)
    if context and context.get("provider") == "gemini" and context.get("api_key"):
        try:
            grounded = gemini_grounded_search(
                q,
                str(context["api_key"]),
                str(context.get("model") or "gemini-3.5-flash-lite"),
            )
            if grounded.get("summary") or grounded.get("results"):
                return grounded
        except Exception as exc:  # noqa: BLE001
            grounding_note = f"Google Search grounding unavailable ({exc}); used keyless public APIs."

    results: list[dict[str, str]] = []
    seen_urls: set[str] = set()

    def _add(title: str, url: str, snippet: str, source: str) -> None:
        if not title or not url or url in seen_urls or len(results) >= limit:
            return
        seen_urls.add(url)
        results.append({"title": title, "url": url, "snippet": snippet[:350], "source": source})

    # 1. DuckDuckGo Instant Answer API
    try:
        u = f"https://api.duckduckgo.com/?format=json&no_html=1&skip_disambig=1&q={urllib.parse.quote_plus(q)}"
        data = json.loads(urllib.request.urlopen(urllib.request.Request(u, headers=headers), timeout=8).read().decode("utf-8", errors="replace"))
        if data.get("AbstractText") and data.get("AbstractURL"):
            _add(str(data.get("Heading") or q), str(data["AbstractURL"]), str(data["AbstractText"]), "duckduckgo_ia")
        for topic in (data.get("RelatedTopics") or [])[:2]:
            if isinstance(topic, dict) and topic.get("Text") and topic.get("FirstURL"):
                _add(str(topic["Text"])[:80], str(topic["FirstURL"]), str(topic["Text"]), "duckduckgo_ia")
    except Exception:  # noqa: BLE001
        pass

    # 2. Hacker News Algolia Search API (tech news, releases, docs)
    try:
        u = f"https://hn.algolia.com/api/v1/search?hitsPerPage=3&query={urllib.parse.quote_plus(q)}"
        data = json.loads(urllib.request.urlopen(urllib.request.Request(u, headers=headers), timeout=8).read().decode("utf-8", errors="replace"))
        for hit in data.get("hits") or []:
            title = str(hit.get("title") or "").strip()
            url = str(hit.get("url") or "").strip()
            if not url and hit.get("objectID"):
                url = f"https://news.ycombinator.com/item?id={hit['objectID']}"
            snippet = f"Points: {hit.get('points', 0)}, Comments: {hit.get('num_comments', 0)}, Date: {str(hit.get('created_at', ''))[:10]}"
            _add(title, url, snippet, "hacker_news")
    except Exception:  # noqa: BLE001
        pass

    # 3. GitHub Repository Search API (code/libraries/tools)
    if len(results) < limit:
        try:
            u = f"https://api.github.com/search/repositories?per_page=2&q={urllib.parse.quote_plus(q)}"
            data = json.loads(urllib.request.urlopen(urllib.request.Request(u, headers={**headers, "Accept": "application/vnd.github+json"}), timeout=8).read().decode("utf-8", errors="replace"))
            for repo in data.get("items") or []:
                _add(
                    str(repo.get("full_name") or ""),
                    str(repo.get("html_url") or ""),
                    f"★{repo.get('stargazers_count', 0)} — {repo.get('description') or ''}",
                    "github",
                )
        except Exception:  # noqa: BLE001
            pass

    # 4. Stack Exchange (Stack Overflow) API (coding Q&A)
    if len(results) < limit:
        try:
            u = f"https://api.stackexchange.com/2.3/search/advanced?pagesize=2&order=desc&sort=relevance&site=stackoverflow&q={urllib.parse.quote_plus(q)}"
            data = json.loads(urllib.request.urlopen(urllib.request.Request(u, headers=headers), timeout=8).read().decode("utf-8", errors="replace"))
            for item in data.get("items") or []:
                _add(
                    html.unescape(str(item.get("title") or "")),
                    str(item.get("link") or ""),
                    f"Score: {item.get('score', 0)}, Answers: {item.get('answer_count', 0)}, Answered: {item.get('is_answered', False)}",
                    "stackoverflow",
                )
        except Exception:  # noqa: BLE001
            pass

    # 5. Wikipedia Search API (general reference)
    if len(results) < limit:
        try:
            u = f"https://en.wikipedia.org/w/api.php?action=query&list=search&format=json&srlimit=3&srsearch={urllib.parse.quote_plus(q)}"
            data = json.loads(urllib.request.urlopen(urllib.request.Request(u, headers=headers), timeout=8).read().decode("utf-8", errors="replace"))
            for item in (data.get("query") or {}).get("search") or []:
                title = str(item.get("title") or "").strip()
                pageid = item.get("pageid")
                url = f"https://en.wikipedia.org/?curid={pageid}" if pageid else f"https://en.wikipedia.org/wiki/{urllib.parse.quote(title.replace(' ', '_'))}"
                raw_snip = re.sub(r"<[^>]+>", "", str(item.get("snippet") or ""))
                _add(title, url, html.unescape(raw_snip), "wikipedia")
        except Exception:  # noqa: BLE001
            pass

    # 6. arXiv API (research papers)
    if len(results) < limit:
        try:
            u = f"https://export.arxiv.org/api/query?max_results=2&search_query=all:{urllib.parse.quote_plus(q)}"
            raw_xml = urllib.request.urlopen(urllib.request.Request(u, headers=headers), timeout=8).read()
            root = ET.fromstring(raw_xml)
            ns = {"a": "http://www.w3.org/2005/Atom"}
            for entry in root.findall("a:entry", ns):
                title = " ".join((entry.findtext("a:title", "", ns) or "").split())
                link = (entry.findtext("a:id", "", ns) or "").strip()
                summary = " ".join((entry.findtext("a:summary", "", ns) or "").split())
                _add(title, link, summary, "arxiv")
        except Exception:  # noqa: BLE001
            pass

    if not results:
        return {
            "ok": False,
            "query": q,
            "error": (grounding_note + " No search results found. Do not repeat similar searches; use fetch_url on a known official URL or report the blocker.").strip(),
        }
    out: dict[str, Any] = {"ok": True, "query": q, "results": results}
    if grounding_note:
        out["note"] = grounding_note
    return out


def fetch_url(url: str) -> dict[str, Any]:
    u = url.strip()
    if not _is_public_url(u):
        return {"ok": False, "error": "Blocked or invalid URL (only public http/https URLs allowed)."}
    req = urllib.request.Request(
        u,
        headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Relay2/2.0"},
    )
    try:
        with urllib.request.urlopen(req, timeout=20) as resp:
            ctype = (resp.headers.get("Content-Type") or "").lower()
            raw = resp.read(300_000).decode("utf-8", errors="replace")
        if "html" in ctype or raw.lstrip().lower().startswith(("<!doctype", "<html")):
            parser = _HTMLTextExtractor()
            parser.feed(raw)
            text = re.sub(r"\n{3,}", "\n\n", "".join(parser.chunks)).strip()
        else:
            text = raw.strip()
        return {"ok": True, "url": u, "content_type": ctype, "content": _truncate(text)}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"Fetch failed: {exc}"}


TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "name": "list_directory",
        "description": "List files and folders inside a directory relative to the workspace.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {
                    "type": "string",
                    "description": "Directory path relative to workspace. Defaults to '.'.",
                }
            },
            "required": [],
        },
    },
    {
        "name": "read_file",
        "description": "Read a text or Office (.docx/.xlsx/.pptx) file, optionally specifying 1-based start_line and end_line.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File path."},
                "start_line": {"type": "integer", "description": "Optional 1-based start line."},
                "end_line": {"type": "integer", "description": "Optional 1-based end line (inclusive)."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "write_file",
        "description": "Create or overwrite a text file with the given content. Creates parent directories and records an undo snapshot.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File path."},
                "content": {"type": "string", "description": "Full text content to write."},
            },
            "required": ["path", "content"],
        },
    },
    {
        "name": "edit_file",
        "description": "Replace an exact text snippet in an existing file and record an undo snapshot.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File path."},
                "target": {"type": "string", "description": "Exact existing text to replace."},
                "replacement": {"type": "string", "description": "New replacement text."},
            },
            "required": ["path", "target", "replacement"],
        },
    },
    {
        "name": "delete_file",
        "description": "Delete a file or directory inside the workspace.",
        "parameters": {
            "type": "object",
            "properties": {
                "path": {"type": "string", "description": "File or directory path to delete."},
            },
            "required": ["path"],
        },
    },
    {
        "name": "run_command",
        "description": "Execute a shell command inside the workspace directory and return stdout, stderr, and exit code.",
        "parameters": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "Command line string to execute."},
                "timeout": {"type": "integer", "description": "Timeout in seconds (default 60, max 300)."},
            },
            "required": ["command"],
        },
    },
    {
        "name": "web_search",
        "description": "Search the web using public APIs (DuckDuckGo Instant Answer, Hacker News Algolia, Wikipedia) and return titles, URLs, and snippets. Follow up with fetch_url to read full articles.",
        "parameters": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Search query string."},
                "max_results": {"type": "integer", "description": "Max results (default 5, max 10)."},
            },
            "required": ["query"],
        },
    },
    {
        "name": "fetch_url",
        "description": "Fetch a public http/https webpage or text resource and return its extracted readable text.",
        "parameters": {
            "type": "object",
            "properties": {
                "url": {"type": "string", "description": "Public http/https URL."},
            },
            "required": ["url"],
        },
    },
]


def _to_gemini_schema(schema: dict[str, Any]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, val in schema.items():
        if key == "type" and isinstance(val, str):
            out[key] = val.upper()
        elif key == "properties" and isinstance(val, dict):
            out[key] = {k: _to_gemini_schema(v) for k, v in val.items()}
        elif key == "items" and isinstance(val, dict):
            out[key] = _to_gemini_schema(val)
        else:
            out[key] = val
    return out


def gemini_tool_declarations() -> list[dict[str, Any]]:
    return [
        {
            "function_declarations": [
                {
                    "name": t["name"],
                    "description": t["description"],
                    "parameters": _to_gemini_schema(t["parameters"]),
                }
                for t in TOOL_SCHEMAS
            ]
        }
    ]


def openai_tool_declarations() -> list[dict[str, Any]]:
    return [
        {
            "type": "function",
            "function": {
                "name": t["name"],
                "description": t["description"],
                "parameters": t["parameters"],
            },
        }
        for t in TOOL_SCHEMAS
    ]


def requires_confirmation(tool_name: str, confirm_commands: bool) -> bool:
    return confirm_commands and tool_name in {"run_command", "delete_file"}


def execute_tool(
    name: str,
    args: dict[str, Any],
    workspace: Path,
    lock_to_workspace: bool = True,
    context: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Execute a named tool and return a JSON-serializable result dict."""
    workspace.mkdir(parents=True, exist_ok=True)
    try:
        if name == "list_directory":
            target = resolve_path(workspace, str(args.get("path") or "."), lock_to_workspace)
            if not target.exists():
                return {"ok": False, "error": f"Directory not found: {target}"}
            if not target.is_dir():
                return {"ok": False, "error": f"Not a directory: {target}"}
            entries = []
            for entry in sorted(target.iterdir(), key=lambda p: (not p.is_dir(), p.name.lower())):
                try:
                    size = entry.stat().st_size if entry.is_file() else None
                except OSError:
                    size = None
                entries.append(
                    {
                        "name": entry.name,
                        "type": "dir" if entry.is_dir() else "file",
                        "size": size,
                    }
                )
            return {"ok": True, "path": str(target), "entries": entries[:500]}

        if name == "read_file":
            target = resolve_path(workspace, str(args["path"]), lock_to_workspace)
            if not target.is_file():
                return {"ok": False, "error": f"File not found: {target}"}
            if target.suffix.lower() in {".docx", ".xlsx", ".pptx"}:
                extracted = extract_office_text(target, MAX_OUTPUT_CHARS)
                return {"ok": True, "path": str(target), "format": target.suffix.lower(), "content": extracted}
            lines = target.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
            total = len(lines)
            start = max(1, int(args.get("start_line") or 1))
            end = min(total, int(args.get("end_line") or total)) if total > 0 else 0
            snippet = "".join(lines[start - 1 : end]) if total > 0 else ""
            return {
                "ok": True,
                "path": str(target),
                "total_lines": total,
                "start_line": start if total > 0 else 0,
                "end_line": end,
                "content": _truncate(snippet),
            }

        if name == "write_file":
            target = resolve_path(workspace, str(args["path"]), lock_to_workspace)
            content = str(args.get("content", ""))
            if target.suffix.lower() in {".png", ".jpg", ".jpeg", ".gif", ".webp", ".pdf"}:
                return {
                    "ok": False,
                    "error": (
                        f"Cannot write plain text into binary file '{target.name}'. "
                        "Either create an .svg file, generate real binary bytes with Python via run_command, "
                        "or ask the user to upload/paste the real file."
                    ),
                }
            old_text = target.read_text(encoding="utf-8", errors="replace") if target.is_file() else ""
            undo_id = record_undo_snapshot(target, workspace)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content, encoding="utf-8")
            label = str(args["path"])
            return {
                "ok": True,
                "path": str(target),
                "bytes_written": len(content.encode("utf-8")),
                "undo_id": undo_id,
                "diff": make_unified_diff(old_text, content, label),
            }

        if name == "edit_file":
            target = resolve_path(workspace, str(args["path"]), lock_to_workspace)
            if not target.is_file():
                return {"ok": False, "error": f"File not found: {target}"}
            old_str = str(args.get("target", ""))
            new_str = str(args.get("replacement", ""))
            if not old_str:
                return {"ok": False, "error": "target text cannot be empty"}
            text = target.read_text(encoding="utf-8", errors="replace")
            count = text.count(old_str)
            if count == 0:
                return {"ok": False, "error": "target text not found in file"}
            undo_id = record_undo_snapshot(target, workspace)
            updated = text.replace(old_str, new_str)
            target.write_text(updated, encoding="utf-8")
            return {
                "ok": True,
                "path": str(target),
                "replacements": count,
                "undo_id": undo_id,
                "diff": make_unified_diff(text, updated, str(args["path"])),
            }

        if name == "delete_file":
            target = resolve_path(workspace, str(args["path"]), lock_to_workspace)
            if target.resolve() == workspace.resolve():
                return {"ok": False, "error": "Refusing to delete the workspace root directory"}
            if not target.exists():
                return {"ok": False, "error": f"Path not found: {target}"}
            if target.is_dir():
                shutil.rmtree(target)
                return {"ok": True, "path": str(target), "deleted": "directory"}
            undo_id = record_undo_snapshot(target, workspace)
            target.unlink()
            return {"ok": True, "path": str(target), "deleted": "file", "undo_id": undo_id}

        if name == "run_command":
            command = str(args.get("command", "")).strip()
            if not command:
                return {"ok": False, "error": "command cannot be empty"}
            timeout = max(1, min(300, int(args.get("timeout") or 60)))
            if platform.system() == "Windows":
                shell_cmd = ["powershell", "-NoProfile", "-Command", command]
            else:
                shell_cmd = ["/bin/sh", "-c", command]
            proc = subprocess.run(
                shell_cmd,
                cwd=str(workspace.resolve()),
                capture_output=True,
                text=True,
                timeout=timeout,
                env=os.environ.copy(),
            )
            return {
                "ok": proc.returncode == 0,
                "exit_code": proc.returncode,
                "stdout": _truncate(proc.stdout or ""),
                "stderr": _truncate(proc.stderr or ""),
            }

        if name == "web_search":
            return web_search(str(args.get("query", "")), int(args.get("max_results") or 6), context=context)

        if name == "fetch_url":
            return fetch_url(str(args.get("url", "")))

        return {"ok": False, "error": f"Unknown tool: {name}"}

    except subprocess.TimeoutExpired:
        return {"ok": False, "error": f"Command timed out after {args.get('timeout', 60)}s"}
    except Exception as exc:  # noqa: BLE001
        return {"ok": False, "error": f"{type(exc).__name__}: {exc}"}
