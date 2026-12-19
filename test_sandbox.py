"""End-to-end smoke test & offline unit tests for SentinelLoop's sandbox layer.

Tests every spec requirement from docs/SPEC.md:
  1. Offline unit tests (--unit, also run automatically with --local):
     path traversal guards, .env blocking, secret env scrubbing, SSRF blocking,
     -p1/-p0/invalid patch handling, syntax-error rejection, tool dispatcher edge cases.
  2. Sandbox #1: create -> load repo -> list_files -> grep -> read_file -> run_cmd
  3. Start target app (silent readiness check) -> http_request confirms BEFORE leak (200)
     + POST JSON body + restart_app + app_logs
  4. Sandbox #2 (CLEAN STATE via open_patched_sandbox): fresh sandbox -> apply unified
     diff via apply_patch -> check_syntax -> boot check -> exact same http_request
     now returns AFTER blocked (403), while legit owner still gets 200
  5. Both sandboxes deleted cleanly

Usage:
  python test_sandbox.py           # runs live against Daytona (2 clean sandboxes)
  python test_sandbox.py --local   # runs unit tests + LocalFakeSandbox smoke test
  python test_sandbox.py --unit    # runs offline unit tests only (no network/ports)
  python test_sandbox.py --repo-url https://github.com/octocat/Hello-World.git
"""

from __future__ import annotations

import argparse
import difflib
import json
import os
import shlex
import sys
import tempfile
from pathlib import Path

from common import ConfigError, need
from sentinel.sandbox import (
    SANDBOX_TOOL_SCHEMAS,
    DaytonaSandbox,
    LocalFakeSandbox,
    _extract_marked_json,
    _pkill_pattern,
    _prepare_http_spec,
    dispatch_sandbox_tool,
    open_patched_sandbox,
)

VULN_APP = '''"""Minimal stdlib HTTP server with a seeded IDOR bug for sandbox smoke tests."""
import json
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

ORDERS = {
    "123": {"id": "123", "owner": "bob", "total": "$420.00", "address": "742 Evergreen Terrace"},
}


class Handler(BaseHTTPRequestHandler):
    def _send(self, status: int, payload: dict) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            return self._send(200, {"status": "ok"})
        if self.path.startswith("/api/orders/"):
            order_id = self.path.rsplit("/", 1)[-1]
            order = ORDERS.get(order_id)
            if not order:
                return self._send(404, {"error": "not found"})
            # BUG: never checks X-User == order["owner"]!
            return self._send(200, order)
        return self._send(404, {"error": "unknown route"})

    def do_POST(self) -> None:
        if self.path == "/api/echo":
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length).decode("utf-8", errors="replace")
            return self._send(200, {"echo": json.loads(raw) if raw else None})
        return self._send(404, {"error": "unknown route"})

    def log_message(self, fmt: str, *args) -> None:
        pass


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
    print(f"listening on {port}", flush=True)
    HTTPServer(("127.0.0.1", port), Handler).serve_forever()
'''

PATCHED_APP = VULN_APP.replace(
    '# BUG: never checks X-User == order["owner"]!\n            return self._send(200, order)',
    'user = self.headers.get("X-User", "")\n            if user != order["owner"]:\n                return self._send(403, {"error": "forbidden"})\n            return self._send(200, order)',
)


def log_event(evt: dict) -> None:
    print(f"  [event] {evt['type']} -> { {k: v for k, v in evt.items() if k != 'type'} }")


def run_unit_tests() -> None:
    """Fast, zero-network unit tests covering security guards, parity, and edge cases."""
    print("\n=== 0. Offline unit tests (no network/ports required) ===")
    assert len(SANDBOX_TOOL_SCHEMAS) == 7

    # 1. common.need raises ConfigError instead of sys.exit
    old_val = os.environ.pop("SENTINEL_TEST_MISSING_VAR", None)
    try:
        try:
            need("SENTINEL_TEST_MISSING_VAR")
            raise AssertionError("Expected ConfigError")
        except ConfigError:
            pass
    finally:
        if old_val is not None:
            os.environ["SENTINEL_TEST_MISSING_VAR"] = old_val

    # 2. _extract_marked_json tolerates noisy stdout/stderr
    noisy = "WARNING: something on stderr\n__SENTINEL_JSON__:[1, 2, 3]\ntrailing debug line\n"
    assert _extract_marked_json(noisy) == [1, 2, 3]

    # 3. _pkill_pattern never matches itself literally
    pat = _pkill_pattern("python3 app.py")
    assert pat is not None and pat.startswith("[p]")
    assert "python3 app.py" not in pat

    # 4. External URLs rejected in _prepare_http_spec
    for bad_url in ("http://example.com/x", "https://127.0.0.1:15210/", "//evil.test/a"):
        try:
            _prepare_http_spec("GET", bad_url, None, None, 8000, 5)
            raise AssertionError(f"Expected ValueError for {bad_url}")
        except ValueError:
            pass

    # 5. DaytonaSandbox._resolve_path blocks escapes
    dummy_daytona = object.__new__(DaytonaSandbox)
    dummy_daytona.workdir = "/home/daytona/target"
    assert dummy_daytona._resolve_path("app.py") == "/home/daytona/target/app.py"
    for bad_path in ("../secret", "/etc/passwd", "/home/daytona/target_other/x"):
        try:
            dummy_daytona._resolve_path(bad_path)
            raise AssertionError(f"Expected ValueError for {bad_path}")
        except ValueError:
            pass

    with tempfile.TemporaryDirectory() as tmp:
        demo_dir = Path(tmp)
        (demo_dir / "app.py").write_text(VULN_APP, encoding="utf-8")
        (demo_dir / ".env").write_text("SECRET=should-not-be-copied\n", encoding="utf-8")
        (demo_dir / ".env.example").write_text("SECRET=paste-key\n", encoding="utf-8")
        (demo_dir / "binary.dat").write_bytes(b"\xff\xfehello")

        with LocalFakeSandbox() as sb:
            # Missing local_dir raises FileNotFoundError
            try:
                sb.load_repo(local_dir=str(demo_dir / "does_not_exist"))
                raise AssertionError("Expected FileNotFoundError")
            except FileNotFoundError:
                pass

            sb.load_repo(local_dir=str(demo_dir))
            files = sb.list_files()
            assert "app.py" in files and ".env.example" in files and ".env" not in files

            # Non-UTF-8 file reads cleanly without UnicodeDecodeError
            assert "hello" in sb.read_file("binary.dat")

            # Path traversal rejected
            for bad_path in ("../escape.txt", "/etc/passwd"):
                for fn in (
                    lambda p=bad_path: sb.read_file(p),
                    lambda p=bad_path: sb.write_file(p, "x"),
                    lambda p=bad_path: sb.list_files(p),
                    lambda p=bad_path: sb.grep("a", path=p),
                ):
                    try:
                        fn()
                        raise AssertionError(f"Expected ValueError for {bad_path}")
                    except ValueError:
                        pass

            # Direct read of .env blocked even if written directly inside workdir
            (Path(sb.workdir) / ".env").write_text("API_KEY=leak\n", encoding="utf-8")
            try:
                sb.read_file(".env")
                raise AssertionError("Expected PermissionError for .env")
            except PermissionError:
                pass
            assert ".env" not in sb.list_files()
            assert sb.grep("API_KEY") == []

            # Secret env vars scrubbed from run_cmd
            os.environ["QWEN_API_KEY"] = "test-secret-qwen"
            os.environ["CUSTOM_API_KEY"] = "test-secret-custom"
            try:
                env_res = sb.run_cmd(
                    f"{shlex.quote(sys.executable)} -c "
                    + shlex.quote("import os; print(os.getenv('QWEN_API_KEY'), os.getenv('CUSTOM_API_KEY'))")
                )
                assert env_res["exit_code"] == 0
                assert "test-secret" not in env_res["output"]
            finally:
                os.environ.pop("QWEN_API_KEY", None)
                os.environ.pop("CUSTOM_API_KEY", None)

            # apply_patch supports -p0 diffs (common from LLMs) and leaves no .rej/.orig on failure
            p0_diff = "".join(
                difflib.unified_diff(
                    VULN_APP.splitlines(keepends=True),
                    PATCHED_APP.splitlines(keepends=True),
                    fromfile="app.py",
                    tofile="app.py",
                )
            )
            bad_patch = sb.apply_patch("--- a/app.py\n+++ b/app.py\n@@ -1,2 +1,2 @@\n-NO_SUCH_LINE\n+X\n")
            assert not bad_patch["applied"]
            assert not any(f.endswith((".rej", ".orig")) for f in sb.list_files())

            p0_res = sb.apply_patch(p0_diff)
            assert p0_res["applied"], f"Expected -p0 diff to apply, got {p0_res}"
            assert 'self.headers.get("X-User"' in sb.read_file("app.py")

            # dispatch_sandbox_tool edge cases
            assert "error" in json.loads(dispatch_sandbox_tool(sb, "read_file", "not json"))
            assert "error" in json.loads(dispatch_sandbox_tool(sb, "read_file", "[1, 2]"))
            assert "error" in json.loads(dispatch_sandbox_tool(sb, "unknown_tool", {}))
            assert "error" in json.loads(
                dispatch_sandbox_tool(sb, "http_request", {"method": "GET", "path": "http://example.com/"})
            )

            # write_file syntax feedback on invalid Python
            bad_write = json.loads(
                dispatch_sandbox_tool(sb, "write_file", {"path": "broken.py", "content": "def oops(:\n    pass\n"})
            )
            assert bad_write["written"] is True and bad_write["syntax"]["ok"] is False

            # grep truncation prevents context blowup
            sb.write_file("big.txt", "\n".join(f"MATCH {'x' * 600}" for _ in range(30)))
            grep_obs = json.loads(
                dispatch_sandbox_tool(sb, "grep", {"pattern": "MATCH", "path": "big.txt"}, max_output_chars=1200)
            )
            assert grep_obs.get("truncated") is True and len(json.dumps(grep_obs)) <= 2000

        # open_patched_sandbox rejects a syntax-broken patch cleanly
        try:
            with open_patched_sandbox(
                sandbox_cls=LocalFakeSandbox,
                local_dir=str(demo_dir),
                file_overrides={"app.py": "def broken(:\n"},
            ):
                raise AssertionError("Expected syntax failure")
        except RuntimeError as exc:
            assert "syntax check" in str(exc).lower()

    print("  All offline unit tests passed!")


def run_smoke_test(use_local: bool, repo_url: str | None) -> None:
    cls = LocalFakeSandbox if use_local else DaytonaSandbox
    port = 18080 if use_local else 8000
    py_bin = shlex.quote(sys.executable) if use_local else "python3"
    start_cmd = f"{py_bin} app.py {port}"

    unified_diff = "".join(
        difflib.unified_diff(
            VULN_APP.splitlines(keepends=True),
            PATCHED_APP.splitlines(keepends=True),
            fromfile="a/app.py",
            tofile="b/app.py",
        )
    )

    assert len(SANDBOX_TOOL_SCHEMAS) == 7

    with tempfile.TemporaryDirectory() as tmp:
        demo_dir = Path(tmp)
        (demo_dir / "app.py").write_text(VULN_APP, encoding="utf-8")

        events: list[dict] = []

        def record_event(evt: dict) -> None:
            events.append(evt)
            log_event(evt)

        print(f"\n=== 1. Sandbox #1 (BEFORE / vulnerable) in {cls.__name__} ===")
        with cls(on_event=record_event) as sb1:
            if repo_url:
                sb1.load_repo(repo_url=repo_url, local_dir=str(demo_dir))
                if "app.py" not in sb1.list_files():
                    sb1.write_file("app.py", VULN_APP)
            else:
                sb1.load_repo(local_dir=str(demo_dir))

            files = sb1.list_files()
            assert "app.py" in files
            hits = sb1.grep(r"/api/orders/")
            print(f"  grep('/api/orders/') -> {hits}")
            assert len(hits) == 1 and hits[0]["file"] == "app.py"

            # Verify dispatch_sandbox_tool (for Person 2's Qwen loop) + error feedback
            cmd_obs = json.loads(dispatch_sandbox_tool(sb1, "run_cmd", {"command": f"{py_bin} --version"}))
            assert cmd_obs["exit_code"] == 0 and "Python 3" in cmd_obs["output"]
            err_obs = json.loads(dispatch_sandbox_tool(sb1, "read_file", {"path": "does_not_exist.py"}))
            assert "error" in err_obs

            events.clear()
            sb1.start_app(start_cmd, port=port, health_path="/health")
            # Readiness polling should NOT spam http_request events
            assert not any(e["type"] == "http_request" for e in events), f"Unexpected poll events: {events}"
            assert f"listening on {port}" in sb1.app_logs()

            before = sb1.http_request("GET", "/api/orders/123", headers={"X-User": "alice"}, port=port)
            print(f"  BEFORE exploit response: status={before['status']} body={before['body']}")
            assert before["status"] == 200 and "bob" in before["body"], f"Expected leak, got {before}"

            post_resp = sb1.http_request("POST", "/api/echo", body={"hello": "world"}, port=port)
            assert post_resp["status"] == 200 and json.loads(post_resp["body"]) == {"echo": {"hello": "world"}}

            assert sb1.restart_app() is True

        print(f"\n=== 2. Sandbox #2 (CLEAN RE-TEST via open_patched_sandbox) in {cls.__name__} ===")
        with open_patched_sandbox(
            sandbox_cls=cls,
            local_dir=str(demo_dir),
            patch_diff=unified_diff,
            start_cmd=start_cmd,
            port=port,
            health_path="/health",
            on_event=log_event,
        ) as sb2:
            after = sb2.http_request("GET", "/api/orders/123", headers={"X-User": "alice"}, port=port)
            print(f"  AFTER exploit response: status={after['status']} body={after['body']}")
            assert after["status"] == 403, f"Expected 403 after patch, got {after}"

            legit = sb2.http_request("GET", "/api/orders/123", headers={"X-User": "bob"}, port=port)
            print(f"  Legit owner check (bob): status={legit['status']} body={legit['body']}")
            assert legit["status"] == 200 and json.loads(legit["body"])["owner"] == "bob"

    print("\nALL SPEC-ALIGNED SANDBOX TESTS PASSED!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--local", action="store_true", help="Run unit tests + LocalFakeSandbox smoke test")
    parser.add_argument("--unit", action="store_true", help="Run offline unit tests only (no network/ports)")
    parser.add_argument("--repo-url", default=None, help="Optional public git repo URL to also test git.clone")
    args = parser.parse_args()
    if args.unit:
        run_unit_tests()
    else:
        if args.local:
            run_unit_tests()
        run_smoke_test(use_local=args.local, repo_url=args.repo_url)
