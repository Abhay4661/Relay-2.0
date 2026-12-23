"""Unit test suite for Relay 2.0 (Python standard library only)."""

from __future__ import annotations

import re
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app  # noqa: E402
import orchestration  # noqa: E402
import pipeline  # noqa: E402
import scheduler  # noqa: E402
import tools  # noqa: E402
import vv_tools  # noqa: E402


class RelayToolsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="relay_test_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_write_edit_diff_and_undo(self) -> None:
        r1 = tools.execute_tool("write_file", {"path": "sample.txt", "content": "one\ntwo"}, self.tmp)
        self.assertTrue(r1["ok"])
        self.assertIn("+one", r1["diff"])
        r2 = tools.execute_tool("edit_file", {"path": "sample.txt", "target": "two", "replacement": "TWO"}, self.tmp)
        self.assertTrue(r2["ok"])
        self.assertIn("-two", r2["diff"])
        self.assertIn("+TWO", r2["diff"])
        self.assertTrue(tools.apply_undo(r2["undo_id"])["ok"])
        self.assertEqual((self.tmp / "sample.txt").read_text(encoding="utf-8"), "one\ntwo")
        self.assertTrue(tools.apply_undo(r1["undo_id"])["ok"])
        self.assertFalse((self.tmp / "sample.txt").exists())

    def test_workspace_lock_blocks_escape(self) -> None:
        res = tools.execute_tool("read_file", {"path": "../secret.txt"}, self.tmp, True)
        self.assertFalse(res["ok"])
        self.assertIn("outside", res["error"].lower())

    def test_office_docx_text_extraction(self) -> None:
        dx = self.tmp / "demo.docx"
        with zipfile.ZipFile(dx, "w") as zf:
            zf.writestr("word/document.xml", "<document><body><p><r><t>Hello Docx</t></r></p></body></document>")
        self.assertIn("Hello Docx", tools.extract_office_text(dx))

    def test_ssrf_blocks_private_urls(self) -> None:
        self.assertFalse(tools._is_public_url("http://127.0.0.1:8765/api/config"))
        self.assertFalse(tools._is_public_url("http://192.168.1.1/"))

    def test_live_command_streaming(self) -> None:
        chunks = []
        cmd = "Write-Output STREAM_A; Write-Output STREAM_B" if sys.platform == "win32" else "echo STREAM_A; echo STREAM_B"
        res = app._execute_tool_live(
            "run_command",
            {"command": cmd},
            self.tmp,
            True,
            None,
            chunks.append,
        )
        self.assertTrue(res["ok"])
        joined = "".join(c["chunk"] for c in chunks)
        self.assertIn("STREAM_A", joined)
        self.assertIn("STREAM_B", joined)

    def test_workspace_version_and_test_discovery(self) -> None:
        v1 = app._workspace_version(self.tmp)
        (self.tmp / "test_demo.py").write_text("import unittest\nclass T(unittest.TestCase):\n def test_ok(self): self.assertTrue(True)\n", encoding="utf-8")
        v2 = app._workspace_version(self.tmp)
        self.assertNotEqual(v1, v2)
        found = app._discover_tests(self.tmp)
        self.assertEqual(found, ["test_demo.py"])
        tr = app._run_test_file(self.tmp, "test_demo.py")
        self.assertTrue(tr["ok"])


class RelayAppTest(unittest.TestCase):
    def test_secrets_hidden_from_remote_clients(self) -> None:
        cfg = {**app.DEFAULT_CONFIG, "api_key": "gem-secret", "nvidia_api_key": "nv-secret", "search_api_key": "s-secret", "access_pin": "123456"}
        pc = app.public_config(cfg, is_loopback=False)
        for hidden in ("api_key", "nvidia_api_key", "search_api_key", "access_pin"):
            self.assertNotIn(hidden, pc)
        self.assertTrue(pc["has_search_api_key"])
        self.assertTrue(pc["has_nvidia_api_key"])

    def test_session_export_md_and_html(self) -> None:
        sample = {
            "id": "s-test",
            "title": "Demo Export",
            "updated_at": "2026-12-23T00:00:00Z",
            "session_tokens": 42,
            "ui_log": [
                {"type": "user", "text": "hello"},
                {"type": "agent", "text": "world"},
            ],
        }
        md = app._export_session_md(sample)
        html = app._export_session_html(sample)
        self.assertIn("# Demo Export", md)
        self.assertIn("<title>Demo Export</title>", html)

    def test_scheduler_lifecycle(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="relay_sched_"))
        try:
            ran = []
            sc = scheduler.TaskScheduler(tmp / "s.json", lambda t: (ran.append(t["name"]), {"ok": True, "summary": "done"})[1])
            task = sc.add_task("Check", "ping", "daily", "10:15")
            self.assertEqual(len(sc.list_tasks()), 1)
            sc.toggle_task(task["id"], False)
            self.assertFalse(sc.list_tasks()[0]["enabled"])
            out = sc.run_now(task["id"])
            self.assertEqual(out["last_status"], "ok")
            self.assertEqual(ran, ["Check"])
            sc.delete_task(task["id"])
            self.assertEqual(sc.list_tasks(), [])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_frontend_js_syntax(self) -> None:
        html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
        js = re.search(r"<script>([\s\S]*?)</script>", html).group(1)
        proc = subprocess.run(["node", "--check"], input=js, text=True, capture_output=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_vv_uds_and_can_decoders(self) -> None:
        neg = vv_tools.decode_uds("7F 22 31")
        self.assertEqual(neg["type"], "negative_response")
        self.assertEqual(neg["nrc"], "0x31")
        self.assertIn("requestOutOfRange", neg["nrc_name"])

        pos = vv_tools.decode_uds("62 F1 90 4D 41 54")
        self.assertEqual(pos["type"], "positive_response")
        self.assertIn("VINDataIdentifier", pos["did"])
        self.assertEqual(pos["data_ascii"], "MAT")

        sig = vv_tools.decode_can_signal("E8 03 00 00 00 00 00 00", 0, 16, "intel", 0.1, 0.0, False)
        self.assertEqual(sig["raw_dec"], 1000)
        self.assertEqual(sig["physical"], 100.0)

    def test_binary_write_guard(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="relay_bin_"))
        try:
            r = tools.execute_tool("write_file", {"path": "fake.png", "content": "placeholder"}, tmp)
            self.assertFalse(r["ok"])
            self.assertIn("binary", r["error"].lower())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_orchestration_hierarchy_permissions_hooks_compact(self) -> None:
        base = Path(tempfile.mkdtemp(prefix="relay_orch_base_"))
        ws = Path(tempfile.mkdtemp(prefix="relay_orch_ws_"))
        try:
            # 1. Instruction hierarchy: global -> workspace -> subfolder
            (base / "RELAY.md").write_text("GLOBAL_RULE", encoding="utf-8")
            (ws / "RELAY.md").write_text("WS_RULE", encoding="utf-8")
            sub = ws / "ecu" / "bcm"
            sub.mkdir(parents=True)
            (sub / "RELAY.md").write_text("SUB_RULE", encoding="utf-8")
            merged = orchestration.load_instruction_hierarchy(base, ws, ["ecu/bcm/sim.py"])
            self.assertIn("GLOBAL_RULE", merged)
            self.assertIn("WS_RULE", merged)
            self.assertIn("SUB_RULE", merged)

            # 2. Layered permissions: deny > ask > allow
            perms = orchestration.DEFAULT_PERMISSIONS
            self.assertEqual(orchestration.evaluate_permission("run_command", {"command": "shutdown /r"}, perms, False), "deny")
            self.assertEqual(orchestration.evaluate_permission("delete_file", {"path": "a.txt"}, perms, False), "ask")
            self.assertEqual(orchestration.evaluate_permission("run_command", {"command": "pytest -v"}, perms, True), "allow")

            # 3. Lifecycle hooks (post_write python syntax check)
            py_ok = sub / "ok.py"
            py_ok.write_text("x = 1 + 2\n", encoding="utf-8")
            hooks = orchestration.DEFAULT_HOOKS
            res_ok = orchestration.run_hooks("post_write", hooks, ws, {"path": "ecu/bcm/ok.py", "tool": "write_file"})
            self.assertTrue(res_ok and res_ok[0]["ok"])

            # 4. Context compaction
            gh = [{"role": "user", "parts": [{"text": f"msg {i}" * 20}]} for i in range(10)]
            oh = [{"role": "user", "content": f"msg {i}" * 20} for i in range(10)]
            ui = [{"type": "user", "text": f"Turn {i}"} for i in range(10)]
            comp = orchestration.compact_histories(gh, oh, ui, keep_last=2)
            self.assertTrue(comp["ok"])
            self.assertLess(comp["after_chars"], comp["before_chars"])

            # 5. Task memory normalization
            tasks = orchestration.normalize_tasks(["Write CAPL", {"title": "Run HIL", "status": "done"}])
            self.assertEqual(len(tasks), 2)
            self.assertIn("[done] Run HIL", orchestration.format_tasks_prompt(tasks))

            # 6. Custom plugin SSRF guard
            plugs = {"tools": [{"name": "local", "type": "http", "url": "http://127.0.0.1:9999/secret", "enabled": True}]}
            pr = orchestration.execute_custom_tool("plugin_local", {}, plugs, ws)
            self.assertIsNotNone(pr)
            self.assertFalse(pr["ok"])
            self.assertIn("blocked", pr["error"].lower())
        finally:
            shutil.rmtree(base, ignore_errors=True)
            shutil.rmtree(ws, ignore_errors=True)

    def test_steering_and_retryable_detection(self) -> None:
        st = app.AgentState()
        self.assertTrue(st._is_retryable_err(RuntimeError("HTTP 429 Too Many Requests")))
        self.assertTrue(st._is_retryable_err(RuntimeError("HTTP 503 Service Unavailable")))
        self.assertFalse(st._is_retryable_err(RuntimeError("HTTP 401 Unauthorized")))
        with app._STEER_LOCK:
            app._STEER_QUEUE.clear()
            app._STEER_QUEUE.append("switch to unittest")
        notes = st._drain_steering(True, None)
        self.assertEqual(notes, ["switch to unittest"])
        self.assertEqual(len(app._STEER_QUEUE), 0)

    def test_pipeline_cache_rag_router_guardrails_mcp(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="relay_pipe_"))
        try:
            # 1. Semantic cache
            sc = pipeline.SemanticCache(tmp / "cache.json", threshold=0.8)
            sc.store("What is ISO 14229 UDS diagnostic protocol?", "UDS is Unified Diagnostic Services.", "test")
            hit = sc.lookup("What is ISO 14229 UDS protocol?")
            self.assertIsNotNone(hit)
            self.assertIn("Unified Diagnostic Services", hit["reply"])
            # Mutating prompts never hit cache
            self.assertIsNone(sc.lookup("Write a script for ISO 14229 UDS"))

            # 2. Local RAG retrieval
            ws = tmp / "ws"
            ws.mkdir()
            (ws / "bcm_notes.md").write_text("Battery voltage dip below 9V triggers 200ms debounce protection for smart headlights.", encoding="utf-8")
            hits = pipeline.retrieve_rag_context("smart headlight voltage dip debounce", ws, top_k=2)
            self.assertTrue(hits and hits[0]["source"] == "bcm_notes.md")

            # 3. Complexity router
            fast_tier, _ = pipeline.classify_complexity("hi there")
            hard_tier, _ = pipeline.classify_complexity("Design a complete ASPICE UDS CAPL HIL simulator test suite with traceability matrix and pytest report")
            self.assertEqual(fast_tier, "fast")
            self.assertEqual(hard_tier, "reasoning")

            # 4. Output guardrails (secret redaction + JSON check)
            fake_key = "AIza" + "Sy" + "X" * 30
            bad = f"Key: {fake_key}\n```json\n{{bad json}}\n```"
            chk = pipeline.verify_output(bad, ws, [])
            self.assertFalse(chk["ok"])
            self.assertNotIn(fake_key, chk["sanitized"])
            self.assertIn("[REDACTED_SECRET]", chk["sanitized"])

            # 5. MCP stdio JSON-RPC helper (graceful failure on missing binary)
            mr = pipeline.mcp_call_stdio([], "tools/list")
            self.assertFalse(mr["ok"])
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
