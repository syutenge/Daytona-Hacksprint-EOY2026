"""End-to-end smoke test for SentinelLoop's Daytona sandbox layer (Person 1).

Proves the full sandbox primitive cycle needed by Persons 2, 3, and 4:
  1. Create Daytona sandbox (or LocalFakeSandbox with --local)
  2. Load a repo (tests git clone if --repo-url is passed, or direct upload)
  3. List & read files
  4. Start the web app in a background session & wait for /health
  5. Send an HTTP request inside the sandbox (simulating exploit -> HTTP 200 leak)
  6. Patch the file with write_file, restart app (or run in a clean 2nd sandbox)
  7. Re-run the exact same HTTP request (simulating verified fix -> HTTP 403)
  8. Delete sandbox cleanly

Usage:
  python test_sandbox.py           # runs live against Daytona
  python test_sandbox.py --local   # runs against LocalFakeSandbox (instant)
  python test_sandbox.py --repo-url https://github.com/octocat/Hello-World.git
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

from sentinel.sandbox import DaytonaSandbox, LocalFakeSandbox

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

    with tempfile.TemporaryDirectory() as tmp:
        demo_dir = Path(tmp)
        (demo_dir / "app.py").write_text(app_src, encoding="utf-8")

        print(f"\n=== 1. Running BEFORE (vulnerable) in {cls.__name__} ===")
        with cls(on_event=log_event) as sb:
            if repo_url:
                print(f"Testing git clone of {repo_url} (with fallback to upload)...")
                sb.load_repo(repo_url=repo_url, local_dir=str(demo_dir))
                # Ensure our runnable smoke app exists if we cloned an arbitrary repo
                if "app.py" not in sb.list_files():
                    sb.write_file("app.py", app_src)
            else:
                sb.load_repo(local_dir=str(demo_dir))

            files = sb.list_files()
            print(f"  Files in sandbox: {files}")
            assert "app.py" in files
            assert "ORDERS" in sb.read_file("app.py")

            sb.start_app("python3 app.py", port=port, health_path="/health")

            before = sb.http_request("GET", "/api/orders/123", headers={"X-User": "alice"}, port=port)
            print(f"  BEFORE exploit response: status={before['status']} body={before['body']}")
            assert before["status"] == 200 and "bob" in before["body"], f"Expected leak, got {before}"

            print("\n=== 2. Applying patch + restarting app in same sandbox ===")
            sb.write_file("app.py", patched_src)
            sb.restart_app()

            after_same = sb.http_request("GET", "/api/orders/123", headers={"X-User": "alice"}, port=port)
            print(f"  AFTER (same sandbox): status={after_same['status']} body={after_same['body']}")
            assert after_same["status"] == 403, f"Expected 403 after patch, got {after_same}"

            legit = sb.http_request("GET", "/api/orders/123", headers={"X-User": "bob"}, port=port)
            print(f"  Legit owner check (bob): status={legit['status']} body={legit['body']}")
            assert legit["status"] == 200 and json.loads(legit["body"])["owner"] == "bob"

    print("\nALL SANDBOX SMOKE TESTS PASSED!")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--local", action="store_true", help="Run against LocalFakeSandbox instead of Daytona")
    parser.add_argument("--repo-url", default=None, help="Optional public git repo URL to also test git.clone")
    args = parser.parse_args()
    run_smoke_test(use_local=args.local, repo_url=args.repo_url)
