"""Offline checks for problems found in code review. No API keys or credits needed.

Run: python -m unittest test_sandbox_regressions
"""

from __future__ import annotations

import json
import logging
import os
import socket
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

from sentinel.sandbox import (
    DaytonaSandbox,
    LocalFakeSandbox,
    _prepare_http_spec,
    dispatch_sandbox_tool,
    open_patched_sandbox,
)

# Replies with a fixed word, redirects /private, and echoes the request's content type.
SERVER = """
from http.server import BaseHTTPRequestHandler, HTTPServer
import sys

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(302 if self.path == "/private" else 200)
        if self.path == "/private":
            self.send_header("Location", "/login")
        self.end_headers()
        self.wfile.write(b"WORD")

    def do_POST(self):
        self.send_response(200)
        self.end_headers()
        self.wfile.write(self.headers.get("Content-Type", "").encode())

    def log_message(self, *args):
        pass

HTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
"""

DIFF = "--- a/app/main.py\n+++ b/app/main.py\n@@ -1,3 +1,3 @@\n a = 1\n-b = 2\n+b = 20\n c = 3\n"


def free_port() -> int:
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def call(sandbox, name, **args):
    return json.loads(dispatch_sandbox_tool(sandbox, name, args))


class LocalSandboxTests(unittest.TestCase):
    def setUp(self):
        self.sb = LocalFakeSandbox()
        self.addCleanup(self.sb.close)
        self.sb.write_file("app/main.py", "a = 1\nb = 2\nc = 3\n")

    def test_stopped_app_does_not_answer_for_the_next_one(self):
        port = free_port()
        for word in ("old", "new"):
            with LocalFakeSandbox() as sb:
                sb.write_file("server.py", SERVER.replace("WORD", word))
                sb.start_app(f"python3 server.py {port}", port=port)
                self.assertEqual(sb.http_request("GET", "/")["body"], word)

    def test_start_app_refuses_a_port_in_use(self):
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            sock.listen()
            with self.assertRaisesRegex(RuntimeError, "already in use"):
                self.sb.start_app("python3 -c pass", port=sock.getsockname()[1])

    def test_timeout_stops_the_whole_command(self):
        started = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            self.sb.run_cmd('python3 -c "import time; time.sleep(30)"', timeout=1)
        self.assertLess(time.monotonic() - started, 15)

    def test_commands_do_not_see_api_keys(self):
        with patch.dict(os.environ, {"QWEN_API_KEY": "secret-value"}), LocalFakeSandbox() as sb:
            out = sb.run_cmd('python3 -c "import os; print(dict(os.environ))"')["output"]
        self.assertIn("PATH", out)
        self.assertNotIn("secret-value", out)

    def test_file_tools_stay_inside_the_repo(self):
        for path in ("../outside.txt", str(Path(__file__).resolve())):
            self.assertIn("outside the target repo", call(self.sb, "read_file", path=path)["error"])
            self.assertIn("outside the target repo", call(self.sb, "write_file", path=path, content="x")["error"])

    def test_paths_from_a_subfolder_can_be_read(self):
        self.assertEqual(self.sb.list_files("app"), ["app/main.py"])
        for where in ("app", "app/main.py"):
            self.assertEqual(self.sb.grep("b = 2", path=where)[0]["file"], "app/main.py")

    def test_patch_with_wrong_line_counts_is_applied(self):
        self.assertTrue(self.sb.apply_patch(DIFF.replace("-1,3 +1,3", "-1,9 +1,9"))["applied"])
        self.assertEqual(self.sb.read_file("app/main.py"), "a = 1\nb = 20\nc = 3\n")

    def test_patch_without_prefixes_uses_the_right_folder(self):
        self.assertTrue(self.sb.apply_patch(DIFF.replace("a/app", "app").replace("b/app", "app"))["applied"])
        self.assertTrue(self.sb.apply_patch("--- /dev/null\n+++ app/new.py\n@@ -0,0 +1 @@\n+x = 1\n")["applied"])
        self.assertFalse(self.sb.apply_patch("--- /dev/null\n+++ b/app/new.py\n@@ -0,0 +1 @@\n+x = 2\n")["applied"])
        self.assertEqual(self.sb.list_files(), ["app/main.py", "app/new.py"])

    def test_empty_patch_is_not_reported_as_applied(self):
        for diff in ("", "\n  \n"):
            self.assertFalse(call(self.sb, "apply_patch", diff=diff)["applied"])
        with self.assertRaises(ValueError):
            with open_patched_sandbox(sandbox_cls=LocalFakeSandbox, local_dir=".", patch_diff=" "):
                pass

    def test_failed_patch_changes_nothing(self):
        original = "".join(f"line {n}\n" for n in range(1, 21))
        self.sb.write_file("notes.txt", original)
        diff = (
            "--- a/notes.txt\n+++ b/notes.txt\n"
            "@@ -1,3 +1,3 @@\n line 1\n-line 2\n+changed\n line 3\n"
            "@@ -18,3 +18,3 @@\n line 18\n-not there\n+changed\n line 20\n"
        )
        self.assertFalse(self.sb.apply_patch(diff)["applied"])
        self.assertEqual(self.sb.read_file("notes.txt"), original)
        self.assertEqual(self.sb.list_files(), ["app/main.py", "notes.txt"])

    def test_long_file_is_read_in_parts_before_overwrite(self):
        text = "".join(f"value_{n} = {n}\n" for n in range(2000))
        self.sb.write_file("long.py", text)
        first = call(self.sb, "read_file", path="long.py")
        self.assertIn("not been read", call(self.sb, "write_file", path="long.py", content="x = 1\n")["error"])
        self.assertEqual(self.sb.read_file("long.py"), text)

        parts, offset = [first["content"]], first["next_offset"]
        while offset:
            part = call(self.sb, "read_file", path="long.py", offset=offset)
            parts.append(part["content"])
            offset = part.get("next_offset")
        self.assertEqual("".join(parts), text)
        self.assertTrue(call(self.sb, "write_file", path="long.py", content="x = 1\n")["written"])

    def test_tool_output_is_limited(self):
        self.sb.write_file("min.js", "x" * 200_000 + "needle" + "y" * 200_000)
        found = dispatch_sandbox_tool(self.sb, "grep", {"pattern": "needle"})
        self.assertIn("needle", found)
        self.assertLess(len(found), 1_000)
        for n in range(300):
            self.sb.write_file(f"many/file_with_a_long_name_{n:04}.txt", "x")
        self.assertLess(len(dispatch_sandbox_tool(self.sb, "list_files", {})), 9_000)

    def test_redirects_and_json_strings_over_http(self):
        port = free_port()
        self.sb.write_file("server.py", SERVER)
        self.sb.start_app(f"python3 server.py {port}", port=port)
        self.assertEqual(self.sb.http_request("GET", "/private")["status"], 302)
        self.assertEqual(self.sb.http_request("POST", "/login", body='{"user": "alice"}')["body"], "application/json")

    def test_broken_event_listener_does_not_stop_work(self):
        def broken(event):
            raise ConnectionError("UI went away")

        logging.disable(logging.CRITICAL)
        self.addCleanup(logging.disable, logging.NOTSET)
        with LocalFakeSandbox(on_event=broken) as sb:
            sb.write_file("a.txt", "ok")
            self.assertEqual(sb.read_file("a.txt"), "ok")

    def test_retest_runs_setup_and_ignores_unrelated_broken_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            Path(tmp, "app").mkdir()
            Path(tmp, "app", "main.py").write_bytes(b"a = 1\r\nb = 2\r\nc = 3\r\n")  # Windows line endings
            Path(tmp, "template.py").write_text("class {{ name }}:\n", encoding="utf-8")
            options = {"sandbox_cls": LocalFakeSandbox, "local_dir": tmp}
            setup = "python3 -c \"open('installed.txt', 'w').close()\""
            with open_patched_sandbox(**options, patch_diff=DIFF, setup_cmd=setup) as sb:
                self.assertIn("b = 20", sb.read_file("app/main.py"))
                self.assertIn("installed.txt", sb.list_files())
            with self.assertRaisesRegex(RuntimeError, "Setup command failed"):
                with open_patched_sandbox(**options, patch_diff=DIFF, setup_cmd='python3 -c "raise SystemExit(3)"'):
                    pass
            with self.assertRaisesRegex(RuntimeError, "syntax check"):
                with open_patched_sandbox(**options, patch_diff=DIFF.replace("+b = 20", "+b = (")):
                    pass


class RequestTests(unittest.TestCase):
    def spec(self, path="/x", body=None):
        return _prepare_http_spec("POST", path, None, body, 8000, 10)

    def test_only_the_target_app_can_be_reached(self):
        for url in ("https://example.com/a", "HTTP://example.com/a", "http://127.0.0.1@example.com/", "file:///etc/passwd", "//example.com/a"):
            with self.assertRaises(ValueError):
                self.spec(url)
        redirect = "/go?next=http://example.com"  # a URL inside a parameter is a normal test input
        self.assertEqual(self.spec(redirect)["url"], "http://127.0.0.1:8000" + redirect)
        self.assertEqual(self.spec("http://localhost:8000/a")["url"], "http://localhost:8000/a")

    def test_body_formats(self):
        self.assertEqual(self.spec(body=[{"id": 1}])["body"], '[{"id": 1}]')
        self.assertEqual(self.spec(body='[{"id": 1}]')["headers"], {"Content-Type": "application/json"})
        self.assertEqual(self.spec(body="name=alice")["headers"], {})

    def test_model_timeout_is_limited(self):
        for asked, used in ((0, 1), (3600, 60), (20, 20)):
            sandbox = MagicMock()
            sandbox.run_cmd.return_value = {"exit_code": 0, "output": ""}
            call(sandbox, "run_cmd", command="x", timeout=asked)
            sandbox.run_cmd.assert_called_once_with("x", timeout=used)


class DaytonaCleanupTests(unittest.TestCase):
    """Uses a stand-in client, so nothing is created on Daytona."""

    def test_sandbox_is_deleted_when_setup_fails(self):
        client = MagicMock()
        client.v0.create.return_value.get_work_dir.side_effect = ConnectionError("wifi")
        with self.assertRaises(ConnectionError):
            DaytonaSandbox(daytona=client)
        client.v0.delete.assert_called_once()

    def test_delete_is_retried_and_sandbox_expires_anyway(self):
        client, events = MagicMock(), []
        client.v0.create.return_value.get_work_dir.return_value = "/home/daytona"
        client.v0.delete.side_effect = [ConnectionError("wifi"), None]
        with patch("sentinel.sandbox.time.sleep"), DaytonaSandbox(on_event=events.append, daytona=client):
            pass
        self.assertEqual(client.v0.delete.call_count, 2)
        self.assertEqual(events[-1]["type"], "sandbox_deleted")
        params = client.v0.create.call_args.args[0]
        self.assertEqual((params.auto_delete_interval, params.ttl_minutes), (0, 60))


if __name__ == "__main__":
    sys.exit(unittest.main())
