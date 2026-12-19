"""The sandbox interface the agent harness talks to, plus an in-memory fake to build against.

real_sandbox.py wraps Person 1's Daytona and local sandboxes in this same interface, so the
harness never imports Daytona directly.
"""
from __future__ import annotations

import fnmatch
import re
from dataclasses import dataclass, field
from typing import Protocol


@dataclass
class CmdResult:
    exit_code: int
    stdout: str = ""
    stderr: str = ""


@dataclass
class HttpResult:
    status: int
    body: str = ""
    headers: dict = field(default_factory=dict)


class Sandbox(Protocol):
    def list_files(self, path: str = ".") -> list[str]: ...
    def read_file(self, path: str) -> str: ...
    def write_file(self, path: str, content: str) -> None: ...
    def grep(self, pattern: str, path: str = ".") -> list[str]: ...  # "file:line: text" hits
    def run_cmd(self, cmd: str, timeout: int = 30) -> CmdResult: ...
    def http_request(self, method: str, path: str, headers: dict | None = None,
                     body: str | None = None) -> HttpResult: ...
    def start_app(self) -> bool: ...  # boot the target, wait until it answers; False if it won't start
    def close(self) -> None: ...


@dataclass
class AccessCheck:
    """A normal request that must keep working after the patch."""
    name: str
    path: str
    headers: dict
    marker: str  # text the response must contain


@dataclass
class Target:
    """What the agent is told about the target, and what the harness uses to judge exploits."""
    name: str
    briefing: str        # shown to the model: stack, test accounts, tokens
    victim_marker: str   # text that only appears in the victim's data; never shown to the model
    attacker_headers: dict            # login the harness always uses when it replays an exploit
    victim_secrets: tuple[str, ...]   # victim's token and password: an exploit using them proves nothing
    access_checks: tuple[AccessCheck, ...]  # each user can still read their own data


# --- Fake target: a tiny orders API with one seeded broken-access-control bug ---

FAKE_APP = '''from fastapi import FastAPI, Header, HTTPException

app = FastAPI()

TOKENS = {"token-alice": "alice", "token-bob": "bob"}
ORDERS = {
    1: {"id": 1, "owner": "alice", "item": "Coffee beans", "address": "1 Alice Street"},
    2: {"id": 2, "owner": "bob", "item": "Headphones", "address": "42 Bob Avenue"},
}


def current_user(authorization: str) -> str:
    user = TOKENS.get(authorization.removeprefix("Bearer "))
    if not user:
        raise HTTPException(401, "not logged in")
    return user


@app.get("/api/orders/{order_id}")
def get_order(order_id: int, authorization: str = Header(...)):
    user = current_user(authorization)
    order = ORDERS.get(order_id)
    if not order:
        raise HTTPException(404, "no such order")
    return order
'''

FAKE_FILES = {
    "README.md": "# Shop API\n\nRun with `uvicorn app.main:app --port 8000`.\n",
    "requirements.txt": "fastapi\nuvicorn\n",
    "app/__init__.py": "",
    "app/main.py": FAKE_APP,
}

FAKE_TARGET = Target(
    name="shop-api (fake)",
    briefing=(
        "A FastAPI orders service running at http://localhost:8000. "
        "You control the test account alice (header 'Authorization: Bearer token-alice'). "
        "Bob is another customer: never use Bob's login, only alice's."
    ),
    victim_marker="42 Bob Avenue",
    attacker_headers={"Authorization": "Bearer token-alice"},
    victim_secrets=("token-bob",),
    access_checks=(
        AccessCheck("alice reads her own order", "/api/orders/1",
                    {"Authorization": "Bearer token-alice"}, "1 Alice Street"),
        AccessCheck("bob reads his own order", "/api/orders/2",
                    {"Authorization": "Bearer token-bob"}, "42 Bob Avenue"),
    ),
)

_OWNER_CHECK = re.compile(r"owner.*(!=|==|\bis not\b).*user|user.*(!=|==|\bis not\b).*owner")


class FakeSandbox:
    """In-memory stand-in for a Daytona sandbox. Each instance starts from a clean copy.

    It never executes code. The app's HTTP behaviour is simulated: once main.py contains an
    ownership check, other users' orders return 403.
    """

    def __init__(self, files: dict[str, str] | None = None):
        self.files = dict(files or FAKE_FILES)
        self.running = False

    def list_files(self, path: str = ".") -> list[str]:
        prefix = "" if path in (".", "", "/") else path.strip("/") + "/"
        return sorted(f for f in self.files if f.startswith(prefix))

    def read_file(self, path: str) -> str:
        if path not in self.files:
            raise FileNotFoundError(path)
        return self.files[path]

    def write_file(self, path: str, content: str) -> None:
        self.files[path] = content
        self.running = False  # code changed, so the app needs a restart

    def grep(self, pattern: str, path: str = ".") -> list[str]:
        rx = re.compile(pattern)
        hits = []
        for name in self.list_files(path):
            for n, line in enumerate(self.files[name].splitlines(), 1):
                if rx.search(line):
                    hits.append(f"{name}:{n}: {line}")
        return hits

    def run_cmd(self, cmd: str, timeout: int = 30) -> CmdResult:
        if fnmatch.fnmatch(cmd, "python -m py_compile *"):
            path = cmd.split()[-1]
            try:
                compile(self.read_file(path), path, "exec")
                return CmdResult(0)
            except (SyntaxError, FileNotFoundError) as e:
                return CmdResult(1, stderr=str(e))
        return CmdResult(127, stderr=f"fake sandbox: '{cmd}' is not simulated. "
                                     "Use http_request to call the app.")

    def start_app(self) -> bool:
        try:
            compile(self.files["app/main.py"], "app/main.py", "exec")
        except SyntaxError:
            return False
        self.running = True
        return True

    def http_request(self, method, path, headers=None, body=None) -> HttpResult:
        if not self.running:
            raise ConnectionError("app is not running on port 8000")
        m = re.fullmatch(r"/api/orders/(\d+)", path.split("?")[0])
        if method.upper() != "GET" or not m:
            return HttpResult(404, '{"detail":"Not Found"}')
        token = {k.lower(): v for k, v in (headers or {}).items()}.get("authorization", "")
        user = {"token-alice": "alice", "token-bob": "bob"}.get(token.removeprefix("Bearer "))
        if not user:
            return HttpResult(401, '{"detail":"not logged in"}')
        order = {1: ("alice", '{"id":1,"owner":"alice","item":"Coffee beans","address":"1 Alice Street"}'),
                 2: ("bob", '{"id":2,"owner":"bob","item":"Headphones","address":"42 Bob Avenue"}')}.get(int(m[1]))
        if not order:
            return HttpResult(404, '{"detail":"no such order"}')
        if order[0] != user and _OWNER_CHECK.search(self.files["app/main.py"]):
            return HttpResult(403, '{"detail":"not your order"}')
        return HttpResult(200, order[1], {"content-type": "application/json"})

    def close(self) -> None:
        self.running = False
