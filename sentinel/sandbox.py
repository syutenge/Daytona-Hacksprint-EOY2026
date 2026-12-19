"""Daytona sandbox wrapper + matching local fake sandbox for SentinelLoop.

Critical-path contract shared across the team:
- Person 1 (Daytona): owns DaytonaSandbox + LocalFakeSandbox here.
- Person 2 (Qwen agent): plugs tool-calling into SandboxProtocol methods.
- Person 3 (Target/exploit): uses load_repo, start_app, http_request, write_file.
- Person 4 (UI/integrations): subscribes via on_event callback + reads sandbox.id.
"""

from __future__ import annotations

import base64
import json
import os
import posixpath
import shlex
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from pathlib import Path
from typing import Any, Callable, Protocol, runtime_checkable

from daytona.v0 import FileUpload, SessionExecuteRequest

from common import daytona_client

EventCallback = Callable[[dict[str, Any]], None]

# Files/dirs never copied into a sandbox when uploading from a local folder.
_IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache", ".mypy_cache"}
_IGNORED_FILES = {".env", ".DS_Store"}

# Tiny stdlib Python helper executed inside a sandbox to perform HTTP requests
# without requiring curl, httpx, or external network access.
_IN_SANDBOX_HTTP_SCRIPT = r"""
import base64, json, sys, urllib.error, urllib.request

spec = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
data = None
if spec.get("body") is not None:
    data = spec["body"].encode("utf-8")

req = urllib.request.Request(
    url=spec["url"],
    data=data,
    headers=spec.get("headers") or {},
    method=spec["method"].upper(),
)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

try:
    with opener.open(req, timeout=spec.get("timeout", 10)) as resp:
        out = {
            "status": resp.status,
            "headers": dict(resp.headers.items()),
            "body": resp.read().decode("utf-8", errors="replace"),
            "error": None,
        }
except urllib.error.HTTPError as exc:
    out = {
        "status": exc.code,
        "headers": dict(exc.headers.items()) if exc.headers else {},
        "body": exc.read().decode("utf-8", errors="replace") if exc.fp else "",
        "error": None,
    }
except Exception as exc:
    out = {
        "status": 0,
        "headers": {},
        "body": "",
        "error": f"{type(exc).__name__}: {exc}",
    }

print(json.dumps(out))
""".strip()


@runtime_checkable
class SandboxProtocol(Protocol):
    """Shared interface implemented by both DaytonaSandbox and LocalFakeSandbox."""

    id: str
    workdir: str

    def load_repo(
        self,
        repo_url: str | None = None,
        local_dir: str | None = None,
        branch: str | None = None,
    ) -> str: ...

    def list_files(self, path: str = ".") -> list[str]: ...

    def read_file(self, path: str) -> str: ...

    def write_file(self, path: str, content: str) -> None: ...

    def exec(
        self,
        command: str,
        cwd: str | None = None,
        timeout: int = 30,
    ) -> dict[str, Any]: ...

    def start_app(
        self,
        command: str,
        port: int = 8000,
        health_path: str = "/health",
        startup_timeout: float = 20.0,
    ) -> bool: ...

    def restart_app(self) -> bool: ...

    def app_logs(self) -> str: ...

    def http_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: str | dict[str, Any] | None = None,
        port: int | None = None,
        timeout: int = 10,
    ) -> dict[str, Any]: ...

    def close(self) -> None: ...


def _should_skip_file(rel_parts: tuple[str, ...], filename: str) -> bool:
    if any(part in _IGNORED_DIRS for part in rel_parts):
        return True
    if filename in _IGNORED_FILES:
        return True
    if filename.startswith(".env.") and filename != ".env.example":
        return True
    return False


def _prepare_http_spec(
    method: str,
    path: str,
    headers: dict[str, str] | None,
    body: str | dict[str, Any] | None,
    port: int,
    timeout: int,
) -> dict[str, Any]:
    req_headers = dict(headers or {})
    body_str: str | None = None
    if isinstance(body, dict):
        body_str = json.dumps(body)
        if not any(k.lower() == "content-type" for k in req_headers):
            req_headers["Content-Type"] = "application/json"
    elif body is not None:
        body_str = str(body)

    if path.startswith("http://") or path.startswith("https://"):
        url = path
    else:
        normalized = path if path.startswith("/") else f"/{path}"
        url = f"http://127.0.0.1:{port}{normalized}"

    return {
        "method": method.upper(),
        "url": url,
        "headers": req_headers,
        "body": body_str,
        "timeout": timeout,
    }


class DaytonaSandbox:
    """Real isolated Daytona cloud sandbox (SDK 2.x daytona.v0 API).

    Always use as a context manager (`with DaytonaSandbox() as sb:`) or call
    `sb.close()` in a `finally:` block so sandboxes are never leaked.
    """

    def __init__(
        self,
        on_event: EventCallback | None = None,
        daytona: Any | None = None,
    ) -> None:
        self._on_event = on_event
        self._daytona = daytona or daytona_client()
        self._emit("sandbox_creating", {})
        self._sandbox = self._daytona.v0.create()
        self.id: str = str(self._sandbox.id)
        base_dir = (self._sandbox.get_work_dir() or "/home/daytona").rstrip("/")
        self.workdir: str = f"{base_dir}/target"
        self._closed = False

        self._app_command: str | None = None
        self._app_port: int = 8000
        self._health_path: str = "/health"
        self._startup_timeout: float = 20.0
        self._app_session_id: str | None = None
        self._app_cmd_id: str | None = None
        self._app_run_counter: int = 0

        self._emit("sandbox_created", {"sandbox_id": self.id, "workdir": self.workdir})

    def __enter__(self) -> DaytonaSandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _emit(self, event_type: str, data: dict[str, Any]) -> None:
        if self._on_event:
            self._on_event({"type": event_type, "sandbox_id": getattr(self, "id", None), **data})

    def _resolve_path(self, path: str) -> str:
        if path.startswith("/"):
            return posixpath.normpath(path)
        return posixpath.normpath(posixpath.join(self.workdir, path))

    def load_repo(
        self,
        repo_url: str | None = None,
        local_dir: str | None = None,
        branch: str | None = None,
    ) -> str:
        """Clone `repo_url` into the sandbox, or upload `local_dir` directly.

        If both are provided and `git clone` fails (e.g. Daytona Tier 1/2
        outbound network restriction), automatically falls back to uploading
        `local_dir`.
        """
        if not repo_url and not local_dir:
            raise ValueError("Provide at least one of repo_url or local_dir.")

        self.exec(f"rm -rf {shlex.quote(self.workdir)} && mkdir -p {shlex.quote(self.workdir)}", cwd="/")

        if repo_url:
            try:
                self._emit("repo_cloning", {"repo_url": repo_url, "branch": branch})
                self._sandbox.git.clone(repo_url, self.workdir, branch=branch)
                self._emit("repo_loaded", {"source": "git", "repo_url": repo_url, "workdir": self.workdir})
                return self.workdir
            except Exception as exc:
                self._emit("repo_clone_failed", {"repo_url": repo_url, "error": str(exc)})
                if not local_dir:
                    raise RuntimeError(
                        f"git clone failed inside Daytona sandbox (note: Tier 1/2 sandboxes "
                        f"restrict outbound internet; pass local_dir as fallback): {exc}"
                    ) from exc

        assert local_dir is not None
        src_root = Path(local_dir).resolve()
        if not src_root.is_dir():
            raise FileNotFoundError(f"local_dir does not exist or is not a directory: {src_root}")

        uploads: list[FileUpload] = []
        subdirs: set[str] = {self.workdir}
        for file_path in sorted(src_root.rglob("*")):
            if not file_path.is_file():
                continue
            rel = file_path.relative_to(src_root)
            if _should_skip_file(rel.parts[:-1], file_path.name):
                continue
            dst = posixpath.join(self.workdir, rel.as_posix())
            subdirs.add(posixpath.dirname(dst))
            uploads.append(FileUpload(source=file_path.read_bytes(), destination=dst))

        mkdir_cmd = "mkdir -p " + " ".join(shlex.quote(d) for d in sorted(subdirs))
        self.exec(mkdir_cmd, cwd="/")
        if uploads:
            self._sandbox.fs.upload_files(uploads)

        self._emit(
            "repo_loaded",
            {"source": "upload", "local_dir": str(src_root), "files": len(uploads), "workdir": self.workdir},
        )
        return self.workdir

    def list_files(self, path: str = ".") -> list[str]:
        target_dir = self._resolve_path(path)
        py = (
            "import json, os, sys; root = sys.argv[1]; "
            "skip = {'.git', '.venv', 'venv', '__pycache__', 'node_modules'}; "
            "out = []\n"
            "for dp, dns, fns in os.walk(root):\n"
            "    dns[:] = sorted(d for d in dns if d not in skip)\n"
            "    for fn in sorted(fns):\n"
            "        if fn == '.env' or fn.startswith('.env.') and fn != '.env.example': continue\n"
            "        out.append(os.path.relpath(os.path.join(dp, fn), root))\n"
            "print(json.dumps(out))"
        )
        res = self.exec(f"python3 -c {shlex.quote(py)} {shlex.quote(target_dir)}", cwd="/")
        if res["exit_code"] != 0:
            raise RuntimeError(f"list_files failed for {target_dir}: {res['output']}")
        return json.loads(res["output"].strip() or "[]")

    def read_file(self, path: str) -> str:
        full_path = self._resolve_path(path)
        raw = self._sandbox.fs.download_file(full_path)
        if raw is None:
            raise FileNotFoundError(f"File not found in sandbox: {full_path}")
        return raw.decode("utf-8", errors="replace")

    def write_file(self, path: str, content: str) -> None:
        full_path = self._resolve_path(path)
        parent = posixpath.dirname(full_path)
        self.exec(f"mkdir -p {shlex.quote(parent)}", cwd="/")
        self._sandbox.fs.upload_file(content.encode("utf-8"), full_path)
        self._emit("file_written", {"path": path, "bytes": len(content.encode("utf-8"))})

    def exec(
        self,
        command: str,
        cwd: str | None = None,
        timeout: int = 30,
    ) -> dict[str, Any]:
        work_cwd = cwd if cwd is not None else self.workdir
        resp = self._sandbox.process.exec(command, cwd=work_cwd, timeout=timeout)
        return {
            "exit_code": int(resp.exit_code),
            "output": resp.result or "",
        }

    def _stop_app(self) -> None:
        if self._app_session_id:
            try:
                self._sandbox.process.delete_session(self._app_session_id)
            except Exception:
                pass
            self._app_session_id = None
            self._app_cmd_id = None
        # Ensure nothing still holds the port inside the sandbox.
        kill_py = (
            "import os, signal, subprocess\n"
            "p = subprocess.run(['sh', '-c', "
            f"'fuser -k {self._app_port}/tcp 2>/dev/null || pkill -f {shlex.quote(self._app_command or '')} 2>/dev/null || true'"
            "])"
        )
        if self._app_command:
            self.exec(f"python3 -c {shlex.quote(kill_py)}", cwd="/", timeout=10)

    def start_app(
        self,
        command: str,
        port: int = 8000,
        health_path: str = "/health",
        startup_timeout: float = 20.0,
    ) -> bool:
        """Start the target web app in a background Daytona session and wait until ready."""
        self._stop_app()

        self._app_command = command
        self._app_port = port
        self._health_path = health_path
        self._startup_timeout = startup_timeout
        self._app_run_counter += 1

        session_id = f"sentinel-app-{self._app_run_counter}"
        self._sandbox.process.create_session(session_id)
        self._app_session_id = session_id

        launch_cmd = f"cd {shlex.quote(self.workdir)} && {command}"
        exec_resp = self._sandbox.process.execute_session_command(
            session_id,
            SessionExecuteRequest(command=launch_cmd, run_async=True),
        )
        self._app_cmd_id = getattr(exec_resp, "cmd_id", None)

        deadline = time.monotonic() + startup_timeout
        last_probe: dict[str, Any] = {}
        while time.monotonic() < deadline:
            last_probe = self.http_request("GET", health_path, port=port, timeout=3)
            if 100 <= last_probe["status"] < 500:
                self._emit(
                    "app_started",
                    {"command": command, "port": port, "health_status": last_probe["status"]},
                )
                return True
            time.sleep(0.5)

        logs = self.app_logs()
        raise RuntimeError(
            f"Target app did not become ready on port {port} ({health_path}) within "
            f"{startup_timeout}s.\nLast probe: {last_probe}\nApp logs:\n{logs}"
        )

    def restart_app(self) -> bool:
        if not self._app_command:
            raise RuntimeError("No app has been started yet; call start_app(...) first.")
        return self.start_app(
            self._app_command,
            port=self._app_port,
            health_path=self._health_path,
            startup_timeout=self._startup_timeout,
        )

    def app_logs(self) -> str:
        if not self._app_session_id or not self._app_cmd_id:
            return ""
        try:
            logs = self._sandbox.process.get_session_command_logs(
                self._app_session_id, self._app_cmd_id
            )
            stdout = getattr(logs, "stdout", "") or ""
            stderr = getattr(logs, "stderr", "") or ""
            output = getattr(logs, "output", "") or ""
            return output or (stdout + ("\n" + stderr if stderr else ""))
        except Exception as exc:
            return f"<unable to fetch logs: {exc}>"

    def http_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: str | dict[str, Any] | None = None,
        port: int | None = None,
        timeout: int = 10,
    ) -> dict[str, Any]:
        """Run an HTTP request *inside* the sandbox against localhost:<port>."""
        target_port = port if port is not None else self._app_port
        spec = _prepare_http_spec(method, path, headers, body, target_port, timeout)
        encoded = base64.b64encode(json.dumps(spec).encode("utf-8")).decode("ascii")
        cmd = f"python3 -c {shlex.quote(_IN_SANDBOX_HTTP_SCRIPT)} {shlex.quote(encoded)}"
        res = self.exec(cmd, cwd="/", timeout=timeout + 10)
        raw = res["output"].strip()
        try:
            parsed = json.loads(raw.splitlines()[-1]) if raw else {}
        except json.JSONDecodeError:
            parsed = {
                "status": 0,
                "headers": {},
                "body": raw,
                "error": f"Non-JSON response from in-sandbox HTTP helper (exit={res['exit_code']})",
            }
        self._emit(
            "http_request",
            {"method": spec["method"], "path": path, "status": parsed.get("status", 0)},
        )
        return parsed

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            self._daytona.v0.delete(self._sandbox)
        finally:
            self._emit("sandbox_deleted", {"sandbox_id": self.id})


class LocalFakeSandbox:
    """Drop-in local fake sandbox matching SandboxProtocol.

    Lets Person 2 (Qwen agent harness) and Person 3 (target + exploit) develop
    and test offline in <1s without burning Daytona credits, then swap to
    DaytonaSandbox with a single class change.
    """

    def __init__(self, on_event: EventCallback | None = None) -> None:
        self._on_event = on_event
        self.id: str = f"local-{uuid.uuid4().hex[:8]}"
        self._tmp = tempfile.TemporaryDirectory(prefix="sentinel-local-")
        self.workdir: str = str(Path(self._tmp.name) / "target")
        os.makedirs(self.workdir, exist_ok=True)
        self._proc: subprocess.Popen[str] | None = None
        self._log_file = Path(self._tmp.name) / "app.log"
        self._app_command: str | None = None
        self._app_port: int = 8000
        self._health_path: str = "/health"
        self._startup_timeout: float = 15.0
        self._closed = False
        self._emit("sandbox_created", {"sandbox_id": self.id, "workdir": self.workdir})

    def __enter__(self) -> LocalFakeSandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _emit(self, event_type: str, data: dict[str, Any]) -> None:
        if self._on_event:
            self._on_event({"type": event_type, "sandbox_id": self.id, **data})

    def _resolve_path(self, path: str) -> Path:
        p = Path(path)
        return p if p.is_absolute() else (Path(self.workdir) / p)

    def load_repo(
        self,
        repo_url: str | None = None,
        local_dir: str | None = None,
        branch: str | None = None,
    ) -> str:
        if not repo_url and not local_dir:
            raise ValueError("Provide at least one of repo_url or local_dir.")
        shutil.rmtree(self.workdir, ignore_errors=True)
        os.makedirs(self.workdir, exist_ok=True)

        if local_dir:
            src_root = Path(local_dir).resolve()
            for file_path in sorted(src_root.rglob("*")):
                if not file_path.is_file():
                    continue
                rel = file_path.relative_to(src_root)
                if _should_skip_file(rel.parts[:-1], file_path.name):
                    continue
                dst = Path(self.workdir) / rel
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copy2(file_path, dst)
            self._emit("repo_loaded", {"source": "local_copy", "workdir": self.workdir})
            return self.workdir

        assert repo_url is not None
        cmd = ["git", "clone"]
        if branch:
            cmd += ["-b", branch]
        cmd += [repo_url, self.workdir]
        subprocess.run(cmd, check=True, capture_output=True, text=True)
        self._emit("repo_loaded", {"source": "git", "repo_url": repo_url, "workdir": self.workdir})
        return self.workdir

    def list_files(self, path: str = ".") -> list[str]:
        root = self._resolve_path(path)
        out: list[str] = []
        for file_path in sorted(root.rglob("*")):
            if not file_path.is_file():
                continue
            rel = file_path.relative_to(root)
            if _should_skip_file(rel.parts[:-1], file_path.name):
                continue
            out.append(rel.as_posix())
        return out

    def read_file(self, path: str) -> str:
        return self._resolve_path(path).read_text(encoding="utf-8")

    def write_file(self, path: str, content: str) -> None:
        target = self._resolve_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self._emit("file_written", {"path": path, "bytes": len(content.encode("utf-8"))})

    def exec(
        self,
        command: str,
        cwd: str | None = None,
        timeout: int = 30,
    ) -> dict[str, Any]:
        proc = subprocess.run(
            command,
            shell=True,
            cwd=cwd or self.workdir,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return {
            "exit_code": proc.returncode,
            "output": (proc.stdout or "") + (proc.stderr or ""),
        }

    def _stop_app(self) -> None:
        if self._proc and self._proc.poll() is None:
            self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self._proc.kill()
        self._proc = None

    @staticmethod
    def _pick_free_port(preferred: int) -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", preferred))
                return preferred
            except OSError:
                s.bind(("127.0.0.1", 0))
                return int(s.getsockname()[1])

    def start_app(
        self,
        command: str,
        port: int = 8000,
        health_path: str = "/health",
        startup_timeout: float = 15.0,
    ) -> bool:
        self._stop_app()
        self._app_command = command
        self._app_port = port
        self._health_path = health_path
        self._startup_timeout = startup_timeout

        log_fh = self._log_file.open("w", encoding="utf-8")
        self._proc = subprocess.Popen(
            command,
            shell=True,
            cwd=self.workdir,
            stdout=log_fh,
            stderr=subprocess.STDOUT,
            text=True,
        )

        deadline = time.monotonic() + startup_timeout
        last_probe: dict[str, Any] = {}
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                break
            last_probe = self.http_request("GET", health_path, port=port, timeout=2)
            if 100 <= last_probe["status"] < 500:
                self._emit("app_started", {"command": command, "port": port, "health_status": last_probe["status"]})
                return True
            time.sleep(0.25)

        raise RuntimeError(
            f"Local target app failed to start on port {port}.\nLast probe: {last_probe}\nLogs:\n{self.app_logs()}"
        )

    def restart_app(self) -> bool:
        if not self._app_command:
            raise RuntimeError("No app has been started yet.")
        return self.start_app(
            self._app_command,
            port=self._app_port,
            health_path=self._health_path,
            startup_timeout=self._startup_timeout,
        )

    def app_logs(self) -> str:
        if self._log_file.exists():
            return self._log_file.read_text(encoding="utf-8", errors="replace")
        return ""

    def http_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: str | dict[str, Any] | None = None,
        port: int | None = None,
        timeout: int = 10,
    ) -> dict[str, Any]:
        target_port = port if port is not None else self._app_port
        spec = _prepare_http_spec(method, path, headers, body, target_port, timeout)
        data = spec["body"].encode("utf-8") if spec["body"] is not None else None
        req = urllib.request.Request(
            url=spec["url"],
            data=data,
            headers=spec["headers"],
            method=spec["method"],
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=timeout) as resp:
                parsed = {
                    "status": resp.status,
                    "headers": dict(resp.headers.items()),
                    "body": resp.read().decode("utf-8", errors="replace"),
                    "error": None,
                }
        except urllib.error.HTTPError as exc:
            parsed = {
                "status": exc.code,
                "headers": dict(exc.headers.items()) if exc.headers else {},
                "body": exc.read().decode("utf-8", errors="replace") if exc.fp else "",
                "error": None,
            }
        except Exception as exc:
            parsed = {
                "status": 0,
                "headers": {},
                "body": "",
                "error": f"{type(exc).__name__}: {exc}",
            }
        self._emit("http_request", {"method": spec["method"], "path": path, "status": parsed["status"]})
        return parsed

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop_app()
        self._tmp.cleanup()
        self._emit("sandbox_deleted", {"sandbox_id": self.id})
