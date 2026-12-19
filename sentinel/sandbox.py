"""Daytona sandbox wrapper + matching local fake sandbox for SentinelLoop.

Aligned with docs/SPEC.md ("Agent engineering: how the loop actually runs"):
- Person 1 (Daytona): owns DaytonaSandbox, LocalFakeSandbox, open_patched_sandbox.
- Person 2 (Qwen agent): uses SANDBOX_TOOL_SCHEMAS + dispatch_sandbox_tool.
- Person 3 (Target/exploit): uses load_repo, start_app, http_request, apply_patch,
  check_syntax, and open_patched_sandbox for clean re-test verification.
- Person 4 (UI/integrations): subscribes via on_event callback + reads sandbox.id.
"""

from __future__ import annotations

import base64
import json
import os
import posixpath
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Protocol, runtime_checkable

from daytona.v0 import FileUpload, SessionExecuteRequest

from common import daytona_client

EventCallback = Callable[[dict[str, Any]], None]

# Files/dirs never copied into a sandbox when uploading from a local folder,
# and skipped by list_files / grep in both DaytonaSandbox and LocalFakeSandbox.
_IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache", ".mypy_cache"}
_IGNORED_FILES = {".env", ".DS_Store"}

# Prefix printed before JSON payloads from in-sandbox helper scripts so any
# incidental stdout/stderr noise does not break JSON decoding.
_JSON_MARKER = "__SENTINEL_JSON__:"

# Env-var prefixes/suffixes stripped from LocalFakeSandbox child processes so
# orchestrator API keys are never exposed to untrusted target code or run_cmd.
_SECRET_ENV_PREFIXES = ("QWEN_", "DAYTONA_", "NOSANA_", "OPENAI_", "DASHSCOPE_")
_SECRET_ENV_SUFFIXES = ("_API_KEY",)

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

print("__SENTINEL_JSON__:" + json.dumps(out))
""".strip()

_IN_SANDBOX_LIST_SCRIPT = r"""
import base64, json, os, sys

spec = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
root = spec["root"]
skip_dirs = set(spec.get("skip_dirs") or [])
skip_files = set(spec.get("skip_files") or [])

out = []
for dp, dns, fns in os.walk(root):
    dns[:] = sorted(d for d in dns if d not in skip_dirs)
    for fn in sorted(fns):
        if fn in skip_files or fn == ".env" or (fn.startswith(".env.") and fn != ".env.example"):
            continue
        out.append(os.path.relpath(os.path.join(dp, fn), root))

print("__SENTINEL_JSON__:" + json.dumps(out))
""".strip()

_IN_SANDBOX_GREP_SCRIPT = r"""
import base64, json, os, re, sys

spec = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
root = spec["root"]
pattern = spec["pattern"]
max_results = int(spec.get("max_results", 50))
skip_dirs = set(spec.get("skip_dirs") or [])
skip_files = set(spec.get("skip_files") or [])

try:
    rx = re.compile(pattern)
except re.error:
    rx = re.compile(re.escape(pattern))

matches = []
if os.path.isfile(root):
    bn = os.path.basename(root)
    if bn in skip_files or bn == ".env" or (bn.startswith(".env.") and bn != ".env.example"):
        files = []
    else:
        files = [(root, bn)]
else:
    files = []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in skip_dirs)
        for fn in sorted(fns):
            if fn in skip_files or fn == ".env" or (fn.startswith(".env.") and fn != ".env.example"):
                continue
            full = os.path.join(dp, fn)
            files.append((full, os.path.relpath(full, root)))

for full, rel in files:
    try:
        with open(full, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                if rx.search(line):
                    matches.append({"file": rel, "line": lineno, "text": line.rstrip("\r\n")})
                    if len(matches) >= max_results:
                        print("__SENTINEL_JSON__:" + json.dumps(matches))
                        sys.exit(0)
    except OSError:
        continue

print("__SENTINEL_JSON__:" + json.dumps(matches))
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

    def grep(self, pattern: str, path: str = ".", max_results: int = 50) -> list[dict[str, Any]]: ...

    def read_file(self, path: str) -> str: ...

    def write_file(self, path: str, content: str) -> None: ...

    def apply_patch(self, diff: str) -> dict[str, Any]: ...

    def check_syntax(self, paths: list[str] | None = None) -> dict[str, Any]: ...

    def run_cmd(
        self,
        command: str,
        cwd: str | None = None,
        timeout: int = 30,
    ) -> dict[str, Any]: ...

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


# OpenAI-compatible function-calling schemas matching docs/SPEC.md (L120-L129).
# Person 2 can pass SANDBOX_TOOL_SCHEMAS + [REPORT_FINDING_SCHEMA] directly to Qwen.
SANDBOX_TOOL_SCHEMAS: list[dict[str, Any]] = [
    {
        "type": "function",
        "function": {
            "name": "list_files",
            "description": "List files inside the target repository in the sandbox.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {
                        "type": "string",
                        "description": "Relative directory inside the target repo (default '.').",
                    }
                },
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "grep",
            "description": "Search for a regex or text pattern across files in the target repo.",
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Regex or substring to search for."},
                    "path": {"type": "string", "description": "Relative directory or file (default '.')."},
                    "max_results": {
                        "type": "integer",
                        "description": "Maximum number of matches to return (default 50, max 200).",
                    },
                },
                "required": ["pattern"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": "Read the full contents of a file in the target repo.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative file path inside the target repo."}
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": "Write or overwrite a file in the target repo with complete file contents.",
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative file path inside the target repo."},
                    "content": {"type": "string", "description": "Complete file contents to write."},
                },
                "required": ["path", "content"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "apply_patch",
            "description": "Apply a unified diff patch (git diff format) to the target repo.",
            "parameters": {
                "type": "object",
                "properties": {
                    "diff": {"type": "string", "description": "Unified diff patch text."}
                },
                "required": ["diff"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "run_cmd",
            "description": "Run a shell command inside the isolated sandbox in the target repo directory.",
            "parameters": {
                "type": "object",
                "properties": {
                    "command": {"type": "string", "description": "Shell command to run."},
                    "timeout": {"type": "integer", "description": "Timeout in seconds (default 30)."},
                },
                "required": ["command"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "http_request",
            "description": "Send an HTTP request to the target web app running inside the sandbox.",
            "parameters": {
                "type": "object",
                "properties": {
                    "method": {"type": "string", "description": "HTTP method: GET, POST, PUT, DELETE, etc."},
                    "path": {"type": "string", "description": "URL path such as /api/orders/123."},
                    "headers": {
                        "type": "object",
                        "additionalProperties": {"type": "string"},
                        "description": "Optional HTTP headers.",
                    },
                    "body": {
                        "description": "Optional request body (JSON object or raw string).",
                    },
                },
                "required": ["method", "path"],
            },
        },
    },
]


def _truncate(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + f"\n... [truncated {len(text) - max_chars} chars]"


def _truncate_json_list(items: list[Any], max_chars: int) -> tuple[list[Any], bool]:
    kept: list[Any] = []
    total = 2  # "[]"
    for item in items:
        encoded = json.dumps(item)
        added = len(encoded) + (2 if kept else 0)
        if kept and total + added > max_chars:
            return kept, True
        kept.append(item)
        total += added
    return kept, False


def dispatch_sandbox_tool(
    sandbox: SandboxProtocol,
    name: str,
    arguments: str | dict[str, Any],
    max_output_chars: int = 8000,
) -> str:
    """Execute one Qwen tool call safely and return a JSON observation string.

    Never raises tool execution exceptions — catches them and returns structured
    error feedback so the model can self-correct (per docs/SPEC.md L162).
    """
    try:
        parsed_args = json.loads(arguments) if isinstance(arguments, str) else arguments
    except json.JSONDecodeError as exc:
        return json.dumps({"error": f"Invalid JSON tool arguments: {exc}"})

    if parsed_args is None:
        args: dict[str, Any] = {}
    elif isinstance(parsed_args, dict):
        args = parsed_args
    else:
        return json.dumps({"error": f"Tool arguments must be a JSON object, got {type(parsed_args).__name__}"})

    try:
        if name == "list_files":
            files = sandbox.list_files(args.get("path", "."))
            kept, truncated = _truncate_json_list(files, max_output_chars)
            result: Any = {"files": kept}
            if truncated:
                result["truncated"] = True
                result["total_files"] = len(files)
        elif name == "grep":
            max_results = max(1, min(int(args.get("max_results", 50)), 200))
            raw_matches = sandbox.grep(
                args["pattern"],
                path=args.get("path", "."),
                max_results=max_results,
            )
            trimmed_matches = [
                {**m, "text": _truncate(str(m.get("text", "")), 500)} for m in raw_matches
            ]
            kept, truncated = _truncate_json_list(trimmed_matches, max_output_chars)
            result = {"matches": kept}
            if truncated:
                result["truncated"] = True
                result["total_matches"] = len(raw_matches)
        elif name == "read_file":
            result = {"path": args["path"], "content": _truncate(sandbox.read_file(args["path"]), max_output_chars)}
        elif name == "write_file":
            sandbox.write_file(args["path"], args["content"])
            syntax = sandbox.check_syntax([args["path"]]) if args["path"].endswith(".py") else {"ok": True}
            result = {"written": True, "path": args["path"], "syntax": syntax}
        elif name == "apply_patch":
            result = sandbox.apply_patch(args["diff"])
            if result.get("applied"):
                result["syntax"] = sandbox.check_syntax()
        elif name in ("run_cmd", "exec"):
            timeout = max(1, min(int(args.get("timeout", 30)), 60))
            res = sandbox.run_cmd(args["command"], timeout=timeout)
            result = {"exit_code": res["exit_code"], "output": _truncate(res["output"], max_output_chars)}
        elif name == "http_request":
            resp = sandbox.http_request(
                method=args["method"],
                path=args["path"],
                headers=args.get("headers"),
                body=args.get("body"),
            )
            resp["body"] = _truncate(resp.get("body", ""), max_output_chars)
            result = resp
        else:
            result = {"error": f"Unknown sandbox tool: {name}"}
    except Exception as exc:
        result = {"error": f"{type(exc).__name__}: {exc}"}

    return json.dumps(result)


@contextmanager
def open_patched_sandbox(
    *,
    sandbox_cls: type[DaytonaSandbox] | type[LocalFakeSandbox] | None = None,
    repo_url: str | None = None,
    local_dir: str | None = None,
    branch: str | None = None,
    patch_diff: str | None = None,
    file_overrides: dict[str, str] | None = None,
    start_cmd: str | None = None,
    port: int = 8000,
    health_path: str = "/health",
    check_python_syntax: bool = True,
    on_event: EventCallback | None = None,
) -> Iterator[SandboxProtocol]:
    """Spin up a fresh, clean sandbox, apply ONLY the patch, verify syntax & boot.

    Enforces docs/SPEC.md L161 ("Clean state between fix and re-test") and L163
    ("Patch safety: syntax/boot check before re-testing").
    """
    cls = sandbox_cls or DaytonaSandbox
    with cls(on_event=on_event) as sb:
        sb.load_repo(repo_url=repo_url, local_dir=local_dir, branch=branch)

        if patch_diff:
            patch_res = sb.apply_patch(patch_diff)
            if not patch_res["applied"]:
                raise RuntimeError(f"Failed to apply patch in clean sandbox: {patch_res['output']}")

        if file_overrides:
            for rel_path, content in file_overrides.items():
                sb.write_file(rel_path, content)

        if check_python_syntax:
            syntax = sb.check_syntax()
            if not syntax["ok"]:
                raise RuntimeError(f"Patched code failed Python syntax check:\n{syntax['output']}")

        if start_cmd:
            sb.start_app(start_cmd, port=port, health_path=health_path)

        yield sb


def _is_secret_filename(filename: str) -> bool:
    return filename == ".env" or (filename.startswith(".env.") and filename != ".env.example")


def _should_skip_file(rel_parts: tuple[str, ...], filename: str) -> bool:
    if any(part in _IGNORED_DIRS for part in rel_parts):
        return True
    if filename in _IGNORED_FILES or _is_secret_filename(filename):
        return True
    return False


def _scrubbed_local_env() -> dict[str, str]:
    """Return os.environ without orchestrator API keys for LocalFakeSandbox subprocesses."""
    return {
        k: v
        for k, v in os.environ.items()
        if not k.startswith(_SECRET_ENV_PREFIXES) and not k.endswith(_SECRET_ENV_SUFFIXES)
    }


def _extract_marked_json(raw: str) -> Any:
    """Extract the JSON payload after _JSON_MARKER from stdout/stderr output."""
    for line in reversed(raw.splitlines()):
        idx = line.find(_JSON_MARKER)
        if idx != -1:
            return json.loads(line[idx + len(_JSON_MARKER) :])
    raise json.JSONDecodeError("Missing JSON marker in helper output", raw, 0)


def _pkill_pattern(command: str) -> str | None:
    """Build a regex for `pkill -f` that will not match its own shell command."""
    text = command.strip()
    for i, ch in enumerate(text):
        if ch.isalnum():
            return f"{re.escape(text[:i])}[{ch}]{re.escape(text[i + 1:])}"
    return None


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

    stripped = path.strip()
    if "://" in stripped or stripped.startswith("//"):
        raise ValueError(
            f"External URLs are not allowed in http_request; pass a relative path like '/api/orders/123' (got {path!r})."
        )
    normalized = stripped if stripped.startswith("/") else f"/{stripped}"
    url = f"http://127.0.0.1:{port}{normalized}"

    return {
        "method": method.upper(),
        "url": url,
        "headers": req_headers,
        "body": body_str,
        "timeout": timeout,
    }


def _normalize_diff_text(diff: str) -> str:
    text = diff.replace("\r\n", "\n")
    if text and not text.endswith("\n"):
        text += "\n"
    return text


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
        try:
            self.id: str = str(self._sandbox.id)
            base_dir = (self._sandbox.get_work_dir() or "/home/daytona").rstrip("/")
            self.workdir: str = f"{base_dir}/target"
        except Exception:
            try:
                self._daytona.v0.delete(self._sandbox)
            except Exception:
                pass
            raise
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
        root = posixpath.normpath(self.workdir)
        if path.startswith("/"):
            resolved = posixpath.normpath(path)
        else:
            resolved = posixpath.normpath(posixpath.join(root, path))
        if resolved != root and not resolved.startswith(root + "/"):
            raise ValueError(f"Path escapes sandbox workdir ({root}): {path}")
        return resolved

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

        prep = self.run_cmd(
            f"rm -rf {shlex.quote(self.workdir)} && mkdir -p {shlex.quote(self.workdir)}",
            cwd="/",
        )
        if prep["exit_code"] != 0:
            raise RuntimeError(f"Failed to prepare sandbox workdir {self.workdir}: {prep['output']}")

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
        mkdir_res = self.run_cmd(mkdir_cmd, cwd="/")
        if mkdir_res["exit_code"] != 0:
            raise RuntimeError(f"Failed to create directories in sandbox: {mkdir_res['output']}")
        if uploads:
            self._sandbox.fs.upload_files(uploads)

        self._emit(
            "repo_loaded",
            {"source": "upload", "local_dir": str(src_root), "files": len(uploads), "workdir": self.workdir},
        )
        return self.workdir

    def list_files(self, path: str = ".") -> list[str]:
        target_dir = self._resolve_path(path)
        spec = {
            "root": target_dir,
            "skip_dirs": sorted(_IGNORED_DIRS),
            "skip_files": sorted(_IGNORED_FILES),
        }
        encoded = base64.b64encode(json.dumps(spec).encode("utf-8")).decode("ascii")
        res = self.run_cmd(
            f"python3 -c {shlex.quote(_IN_SANDBOX_LIST_SCRIPT)} {shlex.quote(encoded)}",
            cwd="/",
        )
        if res["exit_code"] != 0:
            raise RuntimeError(f"list_files failed for {target_dir}: {res['output']}")
        try:
            return _extract_marked_json(res["output"])
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"list_files returned non-JSON output: {res['output']}") from exc

    def grep(self, pattern: str, path: str = ".", max_results: int = 50) -> list[dict[str, Any]]:
        target_path = self._resolve_path(path)
        spec = {
            "root": target_path,
            "pattern": pattern,
            "max_results": max_results,
            "skip_dirs": sorted(_IGNORED_DIRS),
            "skip_files": sorted(_IGNORED_FILES),
        }
        encoded = base64.b64encode(json.dumps(spec).encode("utf-8")).decode("ascii")
        res = self.run_cmd(
            f"python3 -c {shlex.quote(_IN_SANDBOX_GREP_SCRIPT)} {shlex.quote(encoded)}",
            cwd="/",
        )
        if res["exit_code"] != 0:
            raise RuntimeError(f"grep failed: {res['output']}")
        try:
            return _extract_marked_json(res["output"])
        except json.JSONDecodeError as exc:
            raise RuntimeError(f"grep returned non-JSON output: {res['output']}") from exc

    def read_file(self, path: str) -> str:
        full_path = self._resolve_path(path)
        if _is_secret_filename(posixpath.basename(full_path)):
            raise PermissionError(f"Reading secret file is blocked: {path}")
        raw = self._sandbox.fs.download_file(full_path)
        if raw is None:
            raise FileNotFoundError(f"File not found in sandbox: {full_path}")
        return raw.decode("utf-8", errors="replace")

    def write_file(self, path: str, content: str) -> None:
        full_path = self._resolve_path(path)
        parent = posixpath.dirname(full_path)
        mk = self.run_cmd(f"mkdir -p {shlex.quote(parent)}", cwd="/")
        if mk["exit_code"] != 0:
            raise RuntimeError(f"Failed to create parent directory {parent}: {mk['output']}")
        self._sandbox.fs.upload_file(content.encode("utf-8"), full_path)
        self._emit("file_written", {"path": path, "bytes": len(content.encode("utf-8"))})

    def apply_patch(self, diff: str) -> dict[str, Any]:
        """Apply a unified diff inside self.workdir (`git apply` -p1/-p0, fallback `patch` dry-run + apply)."""
        patch_path = "/tmp/sentinel_patch.diff"
        self._sandbox.fs.upload_file(_normalize_diff_text(diff).encode("utf-8"), patch_path)

        errors: list[str] = []
        applied = False
        method = "git apply"
        output = ""

        for label, cmd in [
            ("git apply", f"git apply --whitespace=nowarn {shlex.quote(patch_path)}"),
            ("git apply -p0", f"git apply -p0 --whitespace=nowarn {shlex.quote(patch_path)}"),
        ]:
            res = self.run_cmd(cmd, cwd=self.workdir)
            if res["exit_code"] == 0:
                applied = True
                method = label
                output = res["output"].strip()
                break
            errors.append(f"{label} failed:\n{res['output'].strip()}")

        if not applied:
            for strip in (1, 0):
                label = f"patch -p{strip}"
                dry_cmd = f"patch --dry-run -N -t -p{strip} -r /dev/null -i {shlex.quote(patch_path)}"
                dry = self.run_cmd(dry_cmd, cwd=self.workdir)
                if dry["exit_code"] == 0:
                    apply_cmd = f"patch -N -t -p{strip} -r /dev/null -i {shlex.quote(patch_path)}"
                    res = self.run_cmd(apply_cmd, cwd=self.workdir)
                    if res["exit_code"] == 0:
                        applied = True
                        method = label
                        output = res["output"].strip()
                        break
                    errors.append(f"{label} failed:\n{res['output'].strip()}")
                else:
                    errors.append(f"{label} (dry-run) failed:\n{dry['output'].strip()}")

        if not applied:
            output = "\n".join(errors)

        self._emit("patch_applied", {"applied": applied, "method": method})
        return {"applied": applied, "method": method, "output": output}

    def check_syntax(self, paths: list[str] | None = None) -> dict[str, Any]:
        """Compile Python files via py_compile so broken patches fail fast."""
        if paths is None:
            py_files = [f for f in self.list_files() if f.endswith(".py")]
        else:
            py_files = [p for p in paths if p.endswith(".py")]

        if not py_files:
            return {"ok": True, "checked": [], "output": ""}

        cmd = "python3 -m py_compile " + " ".join(shlex.quote(p) for p in py_files)
        res = self.run_cmd(cmd, cwd=self.workdir)
        ok = res["exit_code"] == 0
        self._emit("syntax_checked", {"ok": ok, "files": len(py_files)})
        return {"ok": ok, "checked": py_files, "output": res["output"].strip()}

    def run_cmd(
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

    # Alias kept for backward compatibility
    exec = run_cmd

    def _stop_app(self) -> None:
        if self._app_session_id:
            try:
                self._sandbox.process.delete_session(self._app_session_id)
            except Exception:
                pass
            self._app_session_id = None
            self._app_cmd_id = None
        if self._app_command:
            parts = [f"fuser -k {self._app_port}/tcp 2>/dev/null"]
            pat = _pkill_pattern(self._app_command)
            if pat:
                parts.append(f"pkill -f {shlex.quote(pat)} 2>/dev/null")
            parts.append("true")
            self.run_cmd(" || ".join(parts), cwd="/", timeout=10)

    def start_app(
        self,
        command: str,
        port: int = 8000,
        health_path: str = "/health",
        startup_timeout: float = 20.0,
    ) -> bool:
        """Start the target web app in a background Daytona session and poll until ready."""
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
            if self._app_cmd_id:
                try:
                    cmd_status = self._sandbox.process.get_session_command(session_id, self._app_cmd_id)
                    if getattr(cmd_status, "exit_code", None) is not None:
                        break
                except Exception:
                    pass
            last_probe = self._http_request("GET", health_path, port=port, timeout=3, emit_event=False)
            if 100 <= last_probe["status"] < 500:
                self._emit(
                    "app_started",
                    {"command": command, "port": port, "health_status": last_probe["status"]},
                )
                return True
            time.sleep(0.5)

        logs = self.app_logs()
        self._stop_app()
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

    def _http_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: str | dict[str, Any] | None = None,
        port: int | None = None,
        timeout: int = 10,
        emit_event: bool = True,
    ) -> dict[str, Any]:
        target_port = port if port is not None else self._app_port
        spec = _prepare_http_spec(method, path, headers, body, target_port, timeout)
        encoded = base64.b64encode(json.dumps(spec).encode("utf-8")).decode("ascii")
        cmd = f"python3 -c {shlex.quote(_IN_SANDBOX_HTTP_SCRIPT)} {shlex.quote(encoded)}"
        res = self.run_cmd(cmd, cwd="/", timeout=timeout + 10)
        raw = res["output"].strip()
        try:
            parsed = _extract_marked_json(raw) if raw else {}
        except json.JSONDecodeError:
            parsed = {
                "status": 0,
                "headers": {},
                "body": raw,
                "error": f"Non-JSON response from in-sandbox HTTP helper (exit={res['exit_code']})",
            }
        if emit_event:
            self._emit(
                "http_request",
                {"method": spec["method"], "path": path, "status": parsed.get("status", 0)},
            )
        return parsed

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
        return self._http_request(
            method=method,
            path=path,
            headers=headers,
            body=body,
            port=port,
            timeout=timeout,
            emit_event=True,
        )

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
        root = Path(self.workdir).resolve()
        p = Path(path)
        candidate = (p if p.is_absolute() else (root / p)).resolve()
        if not candidate.is_relative_to(root):
            raise ValueError(f"Path escapes sandbox workdir ({root}): {path}")
        return candidate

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

        if repo_url:
            cmd = ["git", "clone"]
            if branch:
                cmd += ["-b", branch]
            cmd += [repo_url, self.workdir]
            try:
                self._emit("repo_cloning", {"repo_url": repo_url, "branch": branch})
                subprocess.run(
                    cmd,
                    check=True,
                    capture_output=True,
                    text=True,
                    env=_scrubbed_local_env(),
                )
                self._emit("repo_loaded", {"source": "git", "repo_url": repo_url, "workdir": self.workdir})
                return self.workdir
            except Exception as exc:
                self._emit("repo_clone_failed", {"repo_url": repo_url, "error": str(exc)})
                if not local_dir:
                    raise RuntimeError(f"git clone failed in LocalFakeSandbox: {exc}") from exc
                shutil.rmtree(self.workdir, ignore_errors=True)
                os.makedirs(self.workdir, exist_ok=True)

        assert local_dir is not None
        src_root = Path(local_dir).resolve()
        if not src_root.is_dir():
            raise FileNotFoundError(f"local_dir does not exist or is not a directory: {src_root}")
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

    def grep(self, pattern: str, path: str = ".", max_results: int = 50) -> list[dict[str, Any]]:
        root = self._resolve_path(path)
        try:
            rx = re.compile(pattern)
        except re.error:
            rx = re.compile(re.escape(pattern))

        matches: list[dict[str, Any]] = []
        if root.is_file():
            targets = [] if _should_skip_file((), root.name) else [(root, root.name)]
        else:
            targets = [
                (p, p.relative_to(root).as_posix())
                for p in sorted(root.rglob("*"))
                if p.is_file() and not _should_skip_file(p.relative_to(root).parts[:-1], p.name)
            ]
        for full, rel in targets:
            try:
                for lineno, line in enumerate(full.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    if rx.search(line):
                        matches.append({"file": rel, "line": lineno, "text": line})
                        if len(matches) >= max_results:
                            return matches
            except OSError:
                continue
        return matches

    def read_file(self, path: str) -> str:
        target = self._resolve_path(path)
        if _is_secret_filename(target.name):
            raise PermissionError(f"Reading secret file is blocked: {path}")
        return target.read_text(encoding="utf-8", errors="replace")

    def write_file(self, path: str, content: str) -> None:
        target = self._resolve_path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content, encoding="utf-8")
        self._emit("file_written", {"path": path, "bytes": len(content.encode("utf-8"))})

    def _run_argv(self, argv: list[str], cwd: str | None = None, timeout: int = 30) -> dict[str, Any]:
        try:
            proc = subprocess.run(
                argv,
                shell=False,
                cwd=cwd or self.workdir,
                capture_output=True,
                text=True,
                timeout=timeout,
                env=_scrubbed_local_env(),
            )
            return {
                "exit_code": proc.returncode,
                "output": (proc.stdout or "") + (proc.stderr or ""),
            }
        except FileNotFoundError as exc:
            return {"exit_code": 127, "output": str(exc)}

    def apply_patch(self, diff: str) -> dict[str, Any]:
        patch_file = Path(self._tmp.name) / "sentinel_patch.diff"
        patch_file.write_text(_normalize_diff_text(diff), encoding="utf-8")
        patch_str = str(patch_file)

        errors: list[str] = []
        applied = False
        method = "git apply"
        output = ""

        for label, argv in [
            ("git apply", ["git", "apply", "--whitespace=nowarn", patch_str]),
            ("git apply -p0", ["git", "apply", "-p0", "--whitespace=nowarn", patch_str]),
        ]:
            res = self._run_argv(argv, cwd=self.workdir)
            if res["exit_code"] == 0:
                applied = True
                method = label
                output = res["output"].strip()
                break
            errors.append(f"{label} failed:\n{res['output'].strip()}")

        if not applied:
            for strip in (1, 0):
                label = f"patch -p{strip}"
                dry = self._run_argv(
                    ["patch", "--dry-run", "-N", "-t", f"-p{strip}", "-r", os.devnull, "-i", patch_str],
                    cwd=self.workdir,
                )
                if dry["exit_code"] == 0:
                    res = self._run_argv(
                        ["patch", "-N", "-t", f"-p{strip}", "-r", os.devnull, "-i", patch_str],
                        cwd=self.workdir,
                    )
                    if res["exit_code"] == 0:
                        applied = True
                        method = label
                        output = res["output"].strip()
                        break
                    errors.append(f"{label} failed:\n{res['output'].strip()}")
                else:
                    errors.append(f"{label} (dry-run) failed:\n{dry['output'].strip()}")

        if not applied:
            output = "\n".join(errors)

        self._emit("patch_applied", {"applied": applied, "method": method})
        return {"applied": applied, "method": method, "output": output}

    def check_syntax(self, paths: list[str] | None = None) -> dict[str, Any]:
        if paths is None:
            py_files = [f for f in self.list_files() if f.endswith(".py")]
        else:
            py_files = [p for p in paths if p.endswith(".py")]

        if not py_files:
            return {"ok": True, "checked": [], "output": ""}

        res = self._run_argv([sys.executable, "-m", "py_compile", *py_files], cwd=self.workdir)
        ok = res["exit_code"] == 0
        self._emit("syntax_checked", {"ok": ok, "files": len(py_files)})
        return {"ok": ok, "checked": py_files, "output": res["output"].strip()}

    def run_cmd(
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
            env=_scrubbed_local_env(),
        )
        return {
            "exit_code": proc.returncode,
            "output": (proc.stdout or "") + (proc.stderr or ""),
        }

    exec = run_cmd

    def _stop_app(self) -> None:
        if self._proc and self._proc.poll() is None:
            if os.name == "posix":
                try:
                    os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
                except ProcessLookupError:
                    pass
            else:
                self._proc.terminate()
            try:
                self._proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                if os.name == "posix":
                    try:
                        os.killpg(os.getpgid(self._proc.pid), signal.SIGKILL)
                    except ProcessLookupError:
                        pass
                else:
                    self._proc.kill()
                self._proc.wait(timeout=3)
        self._proc = None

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

        popen_kwargs: dict[str, Any] = {
            "shell": True,
            "cwd": self.workdir,
            "stderr": subprocess.STDOUT,
            "text": True,
            "env": _scrubbed_local_env(),
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        elif hasattr(subprocess, "CREATE_NEW_PROCESS_GROUP"):
            popen_kwargs["creationflags"] = subprocess.CREATE_NEW_PROCESS_GROUP

        with self._log_file.open("w", encoding="utf-8") as log_fh:
            self._proc = subprocess.Popen(command, stdout=log_fh, **popen_kwargs)

        deadline = time.monotonic() + startup_timeout
        last_probe: dict[str, Any] = {}
        while time.monotonic() < deadline:
            if self._proc.poll() is not None:
                break
            last_probe = self._http_request("GET", health_path, port=port, timeout=2, emit_event=False)
            if 100 <= last_probe["status"] < 500:
                self._emit("app_started", {"command": command, "port": port, "health_status": last_probe["status"]})
                return True
            time.sleep(0.25)

        logs = self.app_logs()
        self._stop_app()
        raise RuntimeError(
            f"Local target app failed to start on port {port}.\nLast probe: {last_probe}\nLogs:\n{logs}"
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

    def _http_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: str | dict[str, Any] | None = None,
        port: int | None = None,
        timeout: int = 10,
        emit_event: bool = True,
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
        if emit_event:
            self._emit("http_request", {"method": spec["method"], "path": path, "status": parsed["status"]})
        return parsed

    def http_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: str | dict[str, Any] | None = None,
        port: int | None = None,
        timeout: int = 10,
    ) -> dict[str, Any]:
        return self._http_request(
            method=method,
            path=path,
            headers=headers,
            body=body,
            port=port,
            timeout=timeout,
            emit_event=True,
        )

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop_app()
        self._tmp.cleanup()
        self._emit("sandbox_deleted", {"sandbox_id": self.id})
