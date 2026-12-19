"""Runs the agent against the real demo app in target/, using Person 1's sandboxes."""
from __future__ import annotations

import socket
from pathlib import Path

from sandbox import AccessCheck, CmdResult, HttpResult, Target
from sentinel.sandbox import DaytonaSandbox, LocalFakeSandbox

TARGET_DIR = Path(__file__).resolve().parent / "target"
_ALICE = {"Authorization": "Bearer tok-alice"}
_BOB = {"Authorization": "Bearer tok-bob"}

DEMO_TARGET = Target(
    name="orders-api",
    briefing=(
        "A FastAPI orders service, already running. Its code is in app.py. "
        "You control the test account alice (header 'Authorization: Bearer tok-alice'). "
        "Bob is another customer: never use Bob's login, only alice's."
    ),
    victim_marker="BOB-CARD-4242-SECRET-7731",
    attacker_headers=_ALICE,
    victim_secrets=("tok-bob", "bob-pw"),
    access_checks=(
        AccessCheck("alice reads her own order", "/api/orders/1", _ALICE, "ALICE-CARD-1111"),
        AccessCheck("bob reads his own order", "/api/orders/2", _BOB, "BOB-CARD-4242-SECRET-7731"),
    ),
)


class RealSandbox:
    """Gives one of Person 1's sandboxes the interface in sandbox.py, with target/ loaded."""

    def __init__(self, box, port: int, setup_cmd: str | None = None):
        self.box, self.port, self.setup_cmd = box, port, setup_cmd
        self.last_error = ""
        try:
            box.load_repo(local_dir=str(TARGET_DIR))
        except BaseException:
            box.close()
            raise

    def list_files(self, path: str = ".") -> list[str]:
        return self.box.list_files(path)

    def read_file(self, path: str) -> str:
        return self.box.read_file(path)

    def write_file(self, path: str, content: str) -> None:
        self.box.write_file(path, content)

    def grep(self, pattern: str, path: str = ".") -> list[str]:
        return [f"{m['file']}:{m['line']}: {m['text']}" for m in self.box.grep(pattern, path)]

    def run_cmd(self, cmd: str, timeout: int = 30) -> CmdResult:
        res = self.box.run_cmd(cmd, timeout=timeout)
        return CmdResult(res["exit_code"], res["output"])

    def http_request(self, method: str, path: str, headers: dict | None = None,
                     body: str | None = None) -> HttpResult:
        res = self.box.http_request(method, path, headers=headers, body=body, port=self.port)
        if not res["status"]:
            raise ConnectionError(res.get("error") or "no response from the app")
        return HttpResult(res["status"], res["body"], res["headers"])

    def start_app(self) -> bool:
        try:
            if self.setup_cmd:
                res = self.box.run_cmd(self.setup_cmd, timeout=180)
                if res["exit_code"] != 0:
                    raise RuntimeError(f"installing the app's packages failed: {res['output'][-1000:]}")
            self.box.start_app(f"python3 -m uvicorn app:app --host 127.0.0.1 --port {self.port}",
                               port=self.port, health_path="/openapi.json", startup_timeout=30)
        except RuntimeError as e:
            self.last_error = f"({e})"
            return False
        return True

    def close(self) -> None:
        self.box.close()


def daytona_sandbox() -> RealSandbox:
    """A real, isolated Daytona sandbox."""
    packages = 'python3 -c "import fastapi, uvicorn" || python3 -m pip install -q fastapi uvicorn'
    return RealSandbox(DaytonaSandbox(), 8000, packages)


def local_sandbox() -> RealSandbox:
    """The same app on this computer. Not isolated: only for the scripted run, never a live model."""
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return RealSandbox(LocalFakeSandbox(), port)
