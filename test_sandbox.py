"""End-to-end smoke test for SentinelLoop's Daytona sandbox layer (Person 1).

Tests every spec requirement from docs/SPEC.md:
  1. Sandbox #1: create -> load repo -> list_files -> grep -> read_file -> run_cmd
  2. Start target app (readiness check) -> http_request confirms BEFORE leak (200)
  3. Dispatch tool call helper (dispatch_sandbox_tool) + error feedback check
  4. Sandbox #2 (CLEAN STATE via open_patched_sandbox): fresh sandbox -> apply unified
     diff via apply_patch -> check_syntax -> boot check -> exact same http_request
     now returns AFTER blocked (403), while legit owner still gets 200
  5. Both sandboxes deleted cleanly

Usage:
  python test_sandbox.py           # runs live against Daytona (2 clean sandboxes)
  python test_sandbox.py --local   # runs against LocalFakeSandbox (instant)
  python test_sandbox.py --repo-url https://github.com/octocat/Hello-World.git
"""

from __future__ import annotations

import argparse
import difflib
import json
import tempfile
from pathlib import Path

from sentinel.sandbox import (
    SANDBOX_TOOL_SCHEMAS,
    DaytonaSandbox,
    LocalFakeSandbox,
    dispatch_sandbox_tool,
    open_patched_sandbox,
)

VULN_APP = '''"""Minimal stdlib HTTP server with a seeded IDOR bug for sandbox smoke tests."""
import json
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

    def log_message(self, fmt: str, *args) -> None:
        pass


if __name__ == "__main__":
    HTTPServer(("127.0.0.1", 8000), Handler).serve_forever()
'''

PATCHED_APP = VULN_APP.replace(
    '# BUG: never checks X-User == order["owner"]!\n            return self._send(200, order)',
    'user = self.headers.get("X-User", "")\n            if user != order["owner"]:\n                return self._send(403, {"error": "forbidden"})\n            return self._send(200, order)',
)


def log_event(evt: dict) -> None:
    print(f"  [event] {evt['type']} -> { {k: v for k, v in evt.items() if k != 'type'} }")


def run_smoke_test(use_local: bool, repo_url: str | None) -> None:
    cls = LocalFakeSandbox if use_local else DaytonaSandbox
    port = 18080 if use_local else 8000
    app_src = VULN_APP.replace("8000", str(port))
    patched_src = PATCHED_APP.replace("8000", str(port))
    unified_diff = "".join(
        difflib.unified_diff(
            app_src.splitlines(keepends=True),
            patched_src.splitlines(keepends=True),
            fromfile="a/app.py",
            tofile="b/app.py",
        )
    )

    assert len(SANDBOX_TOOL_SCHEMAS) == 7

    with tempfile.TemporaryDirectory() as tmp:
        demo_dir = Path(tmp)
        (demo_dir / "app.py").write_text(app_src, encoding="utf-8", newline="\n")

        print(f"\n=== 1. Sandbox #1 (BEFORE / vulnerable) in {cls.__name__} ===")
        with cls(on_event=log_event) as sb1:
            if repo_url:
                sb1.load_repo(repo_url=repo_url, local_dir=str(demo_dir))
                if "app.py" not in sb1.list_files():
                    sb1.write_file("app.py", app_src)
            else:
                sb1.load_repo(local_dir=str(demo_dir))

            files = sb1.list_files()
            assert "app.py" in files
            hits = sb1.grep(r"/api/orders/")
            print(f"  grep('/api/orders/') -> {hits}")
            assert len(hits) == 1 and hits[0]["file"] == "app.py"

            # Verify dispatch_sandbox_tool (for Person 2's Qwen loop) + error feedback
            cmd_obs = json.loads(dispatch_sandbox_tool(sb1, "run_cmd", {"command": "python3 --version"}))
            assert cmd_obs["exit_code"] == 0 and "Python 3" in cmd_obs["output"]
            err_obs = json.loads(dispatch_sandbox_tool(sb1, "read_file", {"path": "does_not_exist.py"}))
            assert "error" in err_obs

            sb1.start_app("python3 app.py", port=port, health_path="/health")

            before = sb1.http_request("GET", "/api/orders/123", headers={"X-User": "alice"}, port=port)
            print(f"  BEFORE exploit response: status={before['status']} body={before['body']}")
            assert before["status"] == 200 and "bob" in before["body"], f"Expected leak, got {before}"

        print(f"\n=== 2. Sandbox #2 (CLEAN RE-TEST via open_patched_sandbox) in {cls.__name__} ===")
        with open_patched_sandbox(
            sandbox_cls=cls,
            local_dir=str(demo_dir),
            patch_diff=unified_diff,
            start_cmd="python3 app.py",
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
    parser.add_argument("--local", action="store_true", help="Run against LocalFakeSandbox instead of Daytona")
    parser.add_argument("--repo-url", default=None, help="Optional public git repo URL to also test git.clone")
    args = parser.parse_args()
    run_smoke_test(use_local=args.local, repo_url=args.repo_url)
