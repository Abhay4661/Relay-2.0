"""Comprehensive automated verification suite for Relay 2.0 (85 tests).

Combined with tests/test_relay.py (15 tests) -> 100 real unit & integration tests
covering security, sandboxing, file ops, diffs/undo, SSRF, UDS/CAN-FD, orchestration,
RAG/cache/router/guardrails, scheduler, exports, PWA assets, and UI integrity.
"""

from __future__ import annotations

import json
import re
import shutil
import sys
import tempfile
import unittest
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


class WorkspaceAndFileToolsTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="relay_ws_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    # --- Path Security (8 tests) ---
    def test_block_dotdot_escape_unix(self) -> None:
        with self.assertRaises(ValueError):
            tools.resolve_path(self.tmp, "../outside.txt", True)

    def test_block_dotdot_escape_os_sep(self) -> None:
        import os
        with self.assertRaises(ValueError):
            tools.resolve_path(self.tmp, os.path.join("..", "outside.txt"), True)

    def test_block_nested_escape(self) -> None:
        with self.assertRaises(ValueError):
            tools.resolve_path(self.tmp, "a/b/../../../secret.txt", True)

    def test_block_absolute_outside_path(self) -> None:
        outside = str((self.tmp.parent / "other.txt").resolve())
        with self.assertRaises(ValueError):
            tools.resolve_path(self.tmp, outside, True)

    def test_allow_nested_relative_path(self) -> None:
        p = tools.resolve_path(self.tmp, "sub/dir/file.py", True)
        self.assertTrue(str(p).startswith(str(self.tmp.resolve())))

    def test_allow_spaces_in_filename(self) -> None:
        r = tools.execute_tool("write_file", {"path": "my folder/test file.txt", "content": "hi"}, self.tmp)
        self.assertTrue(r["ok"])

    def test_allow_unicode_content(self) -> None:
        r = tools.execute_tool("write_file", {"path": "uni.txt", "content": "Ω ±5°C µs — OK"}, self.tmp)
        self.assertTrue(r["ok"])
        rd = tools.execute_tool("read_file", {"path": "uni.txt"}, self.tmp)
        self.assertIn("Ω ±5°C µs", rd["content"])

    def test_allow_empty_file_write(self) -> None:
        r = tools.execute_tool("write_file", {"path": "empty.txt", "content": ""}, self.tmp)
        self.assertTrue(r["ok"])

    # --- File Ops, Diffs, Undo & Binary Guards (14 tests) ---
    def test_read_missing_file_returns_error(self) -> None:
        r = tools.execute_tool("read_file", {"path": "nope.txt"}, self.tmp)
        self.assertFalse(r["ok"])

    def test_write_creates_parent_dirs(self) -> None:
        r = tools.execute_tool("write_file", {"path": "a/b/c/note.md", "content": "hello"}, self.tmp)
        self.assertTrue(r["ok"])
        self.assertTrue((self.tmp / "a/b/c/note.md").is_file())

    def test_overwrite_generates_diff(self) -> None:
        tools.execute_tool("write_file", {"path": "f.txt", "content": "alpha\nbeta"}, self.tmp)
        r = tools.execute_tool("write_file", {"path": "f.txt", "content": "alpha\ngamma"}, self.tmp)
        self.assertTrue(r["ok"])
        self.assertIn("-beta", r["diff"])
        self.assertIn("+gamma", r["diff"])

    def test_edit_missing_target_errors(self) -> None:
        tools.execute_tool("write_file", {"path": "e.txt", "content": "hello world"}, self.tmp)
        r = tools.execute_tool("edit_file", {"path": "e.txt", "target": "xyz", "replacement": "abc"}, self.tmp)
        self.assertFalse(r["ok"])

    def test_edit_missing_file_errors(self) -> None:
        r = tools.execute_tool("edit_file", {"path": "ghost.txt", "target": "a", "replacement": "b"}, self.tmp)
        self.assertFalse(r["ok"])

    def test_delete_and_undo_restore(self) -> None:
        tools.execute_tool("write_file", {"path": "delme.txt", "content": "keep"}, self.tmp)
        d = tools.execute_tool("delete_file", {"path": "delme.txt"}, self.tmp)
        self.assertTrue(d["ok"])
        self.assertFalse((self.tmp / "delme.txt").exists())
        u = tools.apply_undo(d["undo_id"])
        self.assertTrue(u["ok"])
        self.assertEqual((self.tmp / "delme.txt").read_text(encoding="utf-8"), "keep")

    def test_delete_missing_file_errors(self) -> None:
        r = tools.execute_tool("delete_file", {"path": "missing.txt"}, self.tmp)
        self.assertFalse(r["ok"])

    def test_invalid_undo_id_errors(self) -> None:
        r = tools.apply_undo("nonexistent-undo-id")
        self.assertFalse(r["ok"])

    def test_list_directory_returns_entries(self) -> None:
        tools.execute_tool("write_file", {"path": "one.txt", "content": "1"}, self.tmp)
        tools.execute_tool("write_file", {"path": "sub/two.txt", "content": "2"}, self.tmp)
        r = tools.execute_tool("list_directory", {"path": "."}, self.tmp)
        self.assertTrue(r["ok"])
        names = [e["name"] for e in r["entries"]]
        self.assertIn("one.txt", names)

    def test_binary_guard_blocks_jpg(self) -> None:
        self.assertFalse(tools.execute_tool("write_file", {"path": "pic.jpg", "content": "fake"}, self.tmp)["ok"])

    def test_binary_guard_blocks_jpeg(self) -> None:
        self.assertFalse(tools.execute_tool("write_file", {"path": "pic.jpeg", "content": "fake"}, self.tmp)["ok"])

    def test_binary_guard_blocks_pdf(self) -> None:
        self.assertFalse(tools.execute_tool("write_file", {"path": "doc.pdf", "content": "fake"}, self.tmp)["ok"])

    def test_binary_guard_blocks_webp(self) -> None:
        self.assertFalse(tools.execute_tool("write_file", {"path": "pic.webp", "content": "fake"}, self.tmp)["ok"])

    def test_unknown_tool_returns_error(self) -> None:
        r = tools.execute_tool("totally_unknown_tool", {}, self.tmp)
        self.assertFalse(r["ok"])


class SsrfSecurityTest(unittest.TestCase):
    def test_block_localhost(self) -> None:
        self.assertFalse(tools._is_public_url("http://localhost:8000/"))

    def test_block_loopback_ipv4(self) -> None:
        self.assertFalse(tools._is_public_url("http://127.0.0.1/"))

    def test_block_loopback_ipv6(self) -> None:
        self.assertFalse(tools._is_public_url("http://[::1]:8765/"))

    def test_block_rfc1918_10(self) -> None:
        self.assertFalse(tools._is_public_url("http://10.0.0.1/admin"))

    def test_block_rfc1918_172(self) -> None:
        self.assertFalse(tools._is_public_url("http://172.16.5.10/"))

    def test_block_rfc1918_192(self) -> None:
        self.assertFalse(tools._is_public_url("http://192.168.1.246:8765/"))

    def test_block_metadata_link_local(self) -> None:
        self.assertFalse(tools._is_public_url("http://169.254.169.254/latest/meta-data/"))

    def test_block_non_http_scheme(self) -> None:
        self.assertFalse(tools._is_public_url("file:///etc/passwd"))


class VvDecodersComprehensiveTest(unittest.TestCase):
    # --- UDS ISO 14229 (10 tests) ---
    def test_uds_nrc_31_out_of_range(self) -> None:
        r = vv_tools.decode_uds("7F 22 31")
        self.assertEqual(r["nrc"], "0x31")

    def test_uds_nrc_33_security_denied(self) -> None:
        r = vv_tools.decode_uds("7F 27 33")
        self.assertEqual(r["nrc"], "0x33")

    def test_uds_nrc_13_incorrect_length(self) -> None:
        r = vv_tools.decode_uds("7F 22 13")
        self.assertEqual(r["nrc"], "0x13")

    def test_uds_nrc_35_invalid_key(self) -> None:
        r = vv_tools.decode_uds("7F 27 35")
        self.assertEqual(r["nrc"], "0x35")

    def test_uds_nrc_12_subfunc_not_supported(self) -> None:
        r = vv_tools.decode_uds("7F 10 12")
        self.assertEqual(r["nrc"], "0x12")

    def test_uds_pos_session_control(self) -> None:
        r = vv_tools.decode_uds("50 03")
        self.assertEqual(r["type"], "positive_response")

    def test_uds_pos_tester_present(self) -> None:
        r = vv_tools.decode_uds("7E 00")
        self.assertEqual(r["type"], "positive_response")

    def test_uds_req_extended_session(self) -> None:
        r = vv_tools.decode_uds("10 03")
        self.assertEqual(r["type"], "request")

    def test_uds_empty_input(self) -> None:
        r = vv_tools.decode_uds("")
        self.assertFalse(r.get("ok", True))

    def test_uds_invalid_hex(self) -> None:
        r = vv_tools.decode_uds("ZZ XX")
        self.assertFalse(r.get("ok", True))

    # --- CAN & CAN-FD Signal (8 tests) ---
    def test_can_intel_unsigned_basic(self) -> None:
        r = vv_tools.decode_can_signal("E8 03 00 00 00 00 00 00", 0, 16, "intel", 0.1, 0.0, False)
        self.assertEqual(r["physical"], 100.0)

    def test_can_intel_with_offset(self) -> None:
        r = vv_tools.decode_can_signal("50 00 00 00 00 00 00 00", 0, 8, "intel", 1.0, -40.0, False)
        self.assertEqual(r["physical"], 40.0)

    def test_can_intel_signed_negative(self) -> None:
        r = vv_tools.decode_can_signal("FF 00 00 00 00 00 00 00", 0, 8, "intel", 1.0, 0.0, True)
        self.assertEqual(r["physical"], -1.0)

    def test_can_motorola_big_endian(self) -> None:
        r = vv_tools.decode_can_signal("01 02 00 00 00 00 00 00", 0, 16, "motorola", 1.0, 0.0, False)
        self.assertTrue(r["ok"])
        self.assertIsInstance(r["raw_dec"], int)

    def test_can_single_bit_flag_on(self) -> None:
        r = vv_tools.decode_can_signal("01 00 00 00 00 00 00 00", 0, 1, "intel", 1.0, 0.0, False)
        self.assertEqual(r["raw_dec"], 1)

    def test_can_single_bit_flag_off(self) -> None:
        r = vv_tools.decode_can_signal("FE 00 00 00 00 00 00 00", 0, 1, "intel", 1.0, 0.0, False)
        self.assertEqual(r["raw_dec"], 0)

    def test_can_fd_64_byte_frame(self) -> None:
        frame = " ".join(["00"] * 10 + ["20", "4E"] + ["00"] * 52)
        r = vv_tools.decode_can_signal(frame, 80, 16, "intel", 0.01, 0.0, False)
        self.assertTrue(r["ok"])
        self.assertEqual(r["physical"], 200.0)

    def test_can_invalid_hex_returns_error(self) -> None:
        r = vv_tools.decode_can_signal("NOT_HEX", 0, 8, "intel", 1.0, 0.0, False)
        self.assertFalse(r["ok"])


class OrchestrationComprehensiveTest(unittest.TestCase):
    def setUp(self) -> None:
        self.base = Path(tempfile.mkdtemp(prefix="relay_ob_"))
        self.ws = Path(tempfile.mkdtemp(prefix="relay_ow_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.base, ignore_errors=True)
        shutil.rmtree(self.ws, ignore_errors=True)

    def test_hierarchy_empty_when_no_files(self) -> None:
        self.assertEqual(orchestration.load_instruction_hierarchy(self.base, self.ws, []), "")

    def test_hierarchy_order_global_then_ws_then_sub(self) -> None:
        (self.base / "RELAY.md").write_text("G_MARK", encoding="utf-8")
        (self.ws / "RELAY.md").write_text("W_MARK", encoding="utf-8")
        sub = self.ws / "pkg"
        sub.mkdir()
        (sub / "RELAY.md").write_text("S_MARK", encoding="utf-8")
        out = orchestration.load_instruction_hierarchy(self.base, self.ws, ["pkg/a.py"])
        self.assertLess(out.index("G_MARK"), out.index("W_MARK"))
        self.assertLess(out.index("W_MARK"), out.index("S_MARK"))

    def test_permissions_deny_overrides_allow(self) -> None:
        perms = {"allow": ["run_command:*"], "ask": [], "deny": ["run_command:*shutdown*"]}
        self.assertEqual(orchestration.evaluate_permission("run_command", {"command": "shutdown /s"}, perms, False), "deny")

    def test_permissions_ask_overrides_allow(self) -> None:
        perms = {"allow": ["run_command:*"], "ask": ["run_command:*Remove-Item*"], "deny": []}
        self.assertEqual(orchestration.evaluate_permission("run_command", {"command": "Remove-Item foo"}, perms, False), "ask")

    def test_permissions_fallback_confirm_true(self) -> None:
        perms = {"allow": [], "ask": [], "deny": []}
        self.assertEqual(orchestration.evaluate_permission("run_command", {"command": "echo hi"}, perms, True), "ask")

    def test_permissions_fallback_confirm_false(self) -> None:
        perms = {"allow": [], "ask": [], "deny": []}
        self.assertEqual(orchestration.evaluate_permission("run_command", {"command": "echo hi"}, perms, False), "allow")

    def test_hook_post_write_catches_syntax_error(self) -> None:
        bad = self.ws / "broken.py"
        bad.write_text("def oops(:\n", encoding="utf-8")
        res = orchestration.run_hooks("post_write", orchestration.DEFAULT_HOOKS, self.ws, {"path": "broken.py", "tool": "write_file"})
        self.assertTrue(res)
        self.assertFalse(res[0]["ok"])

    def test_hook_disabled_is_skipped(self) -> None:
        cfg = {"post_write": [{"name": "skipme", "match": "*.py", "command": "exit 1", "enabled": False}]}
        self.assertEqual(orchestration.run_hooks("post_write", cfg, self.ws, {"path": "a.py"}), [])

    def test_plugin_specs_auto_prefix(self) -> None:
        cfg = {"tools": [{"name": "hello", "type": "cli", "command": "echo hi"}]}
        specs = orchestration.custom_tool_specs(cfg)
        self.assertEqual(specs[0]["name"], "plugin_hello")

    def test_plugin_missing_returns_none(self) -> None:
        self.assertIsNone(orchestration.execute_custom_tool("plugin_nope", {}, {"tools": []}, self.ws))

    def test_compact_keeps_tail(self) -> None:
        gh = [{"role": "user", "parts": [{"text": f"g{i}"}]} for i in range(8)]
        oh = [{"role": "user", "content": f"o{i}"} for i in range(8)]
        ui = [{"type": "user", "text": f"u{i}"} for i in range(8)]
        orchestration.compact_histories(gh, oh, ui, keep_last=2)
        self.assertEqual(gh[-1]["parts"][0]["text"], "g7")
        self.assertEqual(oh[-1]["content"], "o7")

    def test_normalize_tasks_invalid_status_defaults_pending(self) -> None:
        tasks = orchestration.normalize_tasks([{"title": "Check", "status": "weird"}])
        self.assertEqual(tasks[0]["status"], "pending")


class PipelineComprehensiveTest(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = Path(tempfile.mkdtemp(prefix="relay_pl_"))

    def tearDown(self) -> None:
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_cache_exact_hit(self) -> None:
        c = pipeline.SemanticCache(self.tmp / "c.json", threshold=0.88)
        c.store("Explain what Python decorators are", "Decorators wrap functions.", "m")
        self.assertIsNotNone(c.lookup("Explain what Python decorators are"))

    def test_cache_miss_on_unrelated(self) -> None:
        c = pipeline.SemanticCache(self.tmp / "c.json", threshold=0.88)
        c.store("Explain what Python decorators are", "Decorators wrap functions.", "m")
        self.assertIsNone(c.lookup("How does TCP congestion control work?"))

    def test_cache_bypass_on_slash_command(self) -> None:
        c = pipeline.SemanticCache(self.tmp / "c.json")
        self.assertFalse(c.is_cacheable("/compact"))

    def test_cache_bypass_on_attachments(self) -> None:
        c = pipeline.SemanticCache(self.tmp / "c.json")
        self.assertFalse(c.is_cacheable("Summarize this document please", has_attachments=True))

    def test_cache_bypass_on_mutating_verb(self) -> None:
        c = pipeline.SemanticCache(self.tmp / "c.json")
        self.assertFalse(c.is_cacheable("Create a new script for logs"))

    def test_cache_clear_and_stats(self) -> None:
        c = pipeline.SemanticCache(self.tmp / "c.json")
        c.store("What is the HTTP 404 status code meaning?", "Not found.", "m")
        self.assertEqual(c.stats()["entries"], 1)
        c.clear()
        self.assertEqual(c.stats()["entries"], 0)

    def test_rag_ranks_relevant_file_first(self) -> None:
        (self.tmp / "alpha.md").write_text("Kubernetes pods manage container networking and ingress routing.", encoding="utf-8")
        (self.tmp / "beta.md").write_text("Baking sourdough bread requires flour, water, salt, and starter.", encoding="utf-8")
        hits = pipeline.retrieve_rag_context("container networking kubernetes pods", self.tmp, top_k=1)
        self.assertEqual(hits[0]["source"], "alpha.md")

    def test_rag_empty_query_returns_empty(self) -> None:
        self.assertEqual(pipeline.retrieve_rag_context("", self.tmp), [])

    def test_router_fast_short_prompt(self) -> None:
        tier, _ = pipeline.classify_complexity("hello!")
        self.assertEqual(tier, "fast")

    def test_router_reasoning_code_block(self) -> None:
        tier, _ = pipeline.classify_complexity("Fix this:\n```python\nx=1\ny=2\n```\nRefactor and debug security issues")
        self.assertEqual(tier, "reasoning")

    def test_guardrail_redacts_nvapi_secret(self) -> None:
        fake = "nvapi-" + "Z" * 30
        chk = pipeline.verify_output(f"leaked {fake}", self.tmp, [])
        self.assertFalse(chk["ok"])
        self.assertNotIn(fake, chk["sanitized"])

    def test_guardrail_redacts_ghp_secret(self) -> None:
        fake = "ghp_" + "9" * 28
        chk = pipeline.verify_output(f"tok={fake}", self.tmp, [])
        self.assertFalse(chk["ok"])
        self.assertNotIn(fake, chk["sanitized"])

    def test_guardrail_accepts_valid_json_block(self) -> None:
        chk = pipeline.verify_output("```json\n{\"ok\": true}\n```", self.tmp, [])
        self.assertTrue(chk["ok"])

    def test_guardrail_flags_missing_claimed_file(self) -> None:
        ev = [{"tool": "write_file", "args": {"path": "ghost.py"}, "result": {"ok": True}}]
        chk = pipeline.verify_output("Created ghost.py", self.tmp, ev)
        self.assertFalse(chk["ok"])


class PwaUiAndExportIntegrityTest(unittest.TestCase):
    def test_manifest_json_valid(self) -> None:
        m = json.loads((ROOT / "static" / "manifest.json").read_text(encoding="utf-8"))
        self.assertEqual(m["display"], "standalone")
        self.assertTrue(m["icons"])

    def test_service_worker_skips_api(self) -> None:
        sw = (ROOT / "static" / "sw.js").read_text(encoding="utf-8")
        self.assertIn("/api/", sw)

    def test_icon_192_is_real_png(self) -> None:
        data = (ROOT / "static" / "icon-192.png").read_bytes()
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_icon_512_is_real_png(self) -> None:
        data = (ROOT / "static" / "icon-512.png").read_bytes()
        self.assertTrue(data.startswith(b"\x89PNG\r\n\x1a\n"))

    def test_ui_has_required_tabs_and_controls(self) -> None:
        html = (ROOT / "static" / "index.html").read_text(encoding="utf-8")
        for token in ("bgCanvas", "promptInput", "teamToggle", "parallelToggle", "orchPanel", "vvPanel", "qaLocBtn", "qaTestBtn", "installAppBtn"):
            self.assertIn(token, html)

    def test_no_real_secrets_in_source_files(self) -> None:
        pat = re.compile(r"(AIza[0-9A-Za-z_\-]{20,}|nvapi-[0-9A-Za-z_\-]{20,}|ghp_[0-9A-Za-z]{20,})")
        for name in ("app.py", "tools.py", "orchestration.py", "pipeline.py", "vv_tools.py", "scheduler.py", "launch_app.py"):
            txt = (ROOT / name).read_text(encoding="utf-8")
            self.assertIsNone(pat.search(txt), f"Unexpected secret-like pattern in {name}")

    def test_export_html_escapes_xss(self) -> None:
        sample = {"id": "s-x", "title": "<script>alert(1)</script>", "ui_log": [{"type": "user", "text": "<img src=x onerror=alert(1)>"}]}
        html = app._export_session_html(sample)
        self.assertNotIn("<script>alert(1)</script>", html)
        self.assertIn("&lt;script&gt;", html)

    def test_usage_tracker_records_totals(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="relay_usg_"))
        try:
            ut = app.UsageTracker(tmp / "usage.json")
            s = ut.record(100, 50, 150, "demo-model")
            self.assertEqual(s["all_time_tokens"], 150)
            self.assertEqual(s["today_calls"], 1)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_scheduler_persists_across_reload(self) -> None:
        tmp = Path(tempfile.mkdtemp(prefix="relay_scp_"))
        try:
            p = tmp / "sched.json"
            s1 = scheduler.TaskScheduler(p, lambda t: {"ok": True, "summary": "ok"})
            s1.add_task("Morning", "ping", "daily", "08:30")
            s2 = scheduler.TaskScheduler(p, lambda t: {"ok": True, "summary": "ok"})
            self.assertEqual(len(s2.list_tasks()), 1)
            self.assertEqual(s2.list_tasks()[0]["name"], "Morning")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_launch_app_is_server_up_handles_unreachable(self) -> None:
        import launch_app
        orig = launch_app.URL
        try:
            launch_app.URL = "http://127.0.0.1:1/"
            self.assertFalse(launch_app.is_server_up())
        finally:
            launch_app.URL = orig

    def test_public_config_hides_pin_from_lan(self) -> None:
        cfg = {**app.DEFAULT_CONFIG, "access_pin": "999999"}
        self.assertNotIn("access_pin", app.public_config(cfg, is_loopback=False))
        self.assertEqual(app.public_config(cfg, is_loopback=True)["access_pin"], "999999")


if __name__ == "__main__":
    unittest.main()
