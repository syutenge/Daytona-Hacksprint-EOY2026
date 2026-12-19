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
import logging
import os
import posixpath
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Callable, Iterator, Protocol, runtime_checkable

from daytona.v0 import CreateSandboxFromSnapshotParams, FileUpload, SessionExecuteRequest

from common import daytona_client

logger = logging.getLogger(__name__)

EventCallback = Callable[[dict[str, Any]], None]

# Limits applied to tool calls made by the model.
_MAX_TOOL_TIMEOUT = 60
_MAX_GREP_RESULTS = 200

# Files/dirs never copied into a sandbox when uploading from a local folder,
# and skipped by list_files / grep in both DaytonaSandbox and LocalFakeSandbox.
_IGNORED_DIRS = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache", ".mypy_cache"}
_IGNORED_FILES = {".env", ".DS_Store"}

# Prefix printed before JSON payloads from in-sandbox helper scripts so any
# incidental stdout/stderr noise does not break JSON decoding.
_JSON_MARKER = "__SENTINEL_JSON__:"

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


class NoRedirect(urllib.request.HTTPRedirectHandler):
    # Report the 3xx itself, so a redirect to a login page is not seen as a 200.
    def redirect_request(self, *args, **kwargs):
        return None


opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect)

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
base = spec["base"]
skip_dirs = set(spec.get("skip_dirs") or [])
skip_files = set(spec.get("skip_files") or [])

out = []
for dp, dns, fns in os.walk(root):
    dns[:] = sorted(d for d in dns if d not in skip_dirs)
    for fn in sorted(fns):
        if fn in skip_files or fn == ".env" or (fn.startswith(".env.") and fn != ".env.example"):
            continue
        out.append(os.path.relpath(os.path.join(dp, fn), base).replace(os.sep, "/"))

print("__SENTINEL_JSON__:" + json.dumps(out))
""".strip()

_IN_SANDBOX_GREP_SCRIPT = r"""
import base64, json, os, re, sys

spec = json.loads(base64.b64decode(sys.argv[1]).decode("utf-8"))
root = spec["root"]
base = spec["base"]
pattern = spec["pattern"]
max_results = int(spec.get("max_results", 50))
skip_dirs = set(spec.get("skip_dirs") or [])
skip_files = set(spec.get("skip_files") or [])

try:
    rx = re.compile(pattern)
except re.error:
    rx = re.compile(re.escape(pattern))


def clip(text, start, limit=500):
    if len(text) <= limit:
        return text
    begin = max(0, start - limit // 2)
    return ("..." if begin else "") + text[begin:begin + limit] + "..."


def skipped(name):
    return name in skip_files or name == ".env" or (name.startswith(".env.") and name != ".env.example")


matches = []
if os.path.isfile(root):
    files = [] if skipped(os.path.basename(root)) else [(root, os.path.relpath(root, base))]
else:
    files = []
    for dp, dns, fns in os.walk(root):
        dns[:] = sorted(d for d in dns if d not in skip_dirs)
        for fn in sorted(fns):
            if skipped(fn):
                continue
            full = os.path.join(dp, fn)
            files.append((full, os.path.relpath(full, base)))

for full, rel in files:
    try:
        with open(full, "r", encoding="utf-8", errors="replace") as fh:
            for lineno, line in enumerate(fh, 1):
                hit = rx.search(line)
                if hit:
                    text = clip(line.rstrip("\r\n"), hit.start())
                    matches.append({"file": rel.replace(os.sep, "/"), "line": lineno, "text": text})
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
        body: Any = None,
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
            "description": "List files in the target repo. Paths are relative to the repo root.",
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
            "description": "Search files in the target repo. Returned paths are relative to the repo root.",
            "parameters": {
                "type": "object",
                "properties": {
                    "pattern": {"type": "string", "description": "Regex or substring to search for."},
                    "path": {"type": "string", "description": "Relative directory or file (default '.')."},
                },
                "required": ["pattern"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "read_file",
            "description": (
                "Read a file in the target repo. Long files come back in parts: "
                "when next_offset is set, call again with offset=next_offset."
            ),
            "parameters": {
                "type": "object",
                "properties": {
                    "path": {"type": "string", "description": "Relative file path inside the target repo."},
                    "offset": {"type": "integer", "description": "First line to return, from 1 (default 1)."},
                    "limit": {"type": "integer", "description": "Maximum number of lines to return."},
                },
                "required": ["path"],
            },
        },
    },
    {
        "type": "function",
        "function": {
            "name": "write_file",
            "description": (
                "Write or overwrite a file with its complete contents. A long file must be "
                "read to the end first; prefer apply_patch for small changes."
            ),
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
                    "timeout": {"type": "integer", "description": "Timeout in seconds, 1-60 (default 30)."},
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
                        "description": "Optional request body (JSON object, JSON array or raw string).",
                    },
                },
                "required": ["method", "path"],
            },
        },
    },
]


def _clip(text: str, start: int, limit: int = 500) -> str:
    """Shorten a very long line to the part around `start`."""
    if len(text) <= limit:
        return text
    begin = max(0, start - limit // 2)
    return ("..." if begin else "") + text[begin : begin + limit] + "..."


def _truncate(text: str, max_chars: int) -> str:
    if len(text) <= max_chars:
        return text
    return text[:max_chars] + f"\n... [truncated {len(text) - max_chars} chars]"


def _emit_event(callback: EventCallback | None, event: dict[str, Any]) -> None:
    """Send an event without letting a broken listener interrupt sandbox work."""
    if not callback:
        return
    try:
        callback(event)
    except Exception:
        logger.exception("on_event callback failed for %s", event.get("type"))


def _limit_items(items: list[Any], max_chars: int) -> tuple[list[Any], int]:
    """Keep as many leading items as fit in max_chars; also return how many were left out."""
    kept: list[Any] = []
    used = 0
    for item in items:
        used += len(json.dumps(item)) + 2
        if used > max_chars:
            break
        kept.append(item)
    return kept, len(items) - len(kept)


def _lines_seen(sandbox: SandboxProtocol) -> dict[str, set[int]]:
    """Line numbers the model has read so far, per file, for one sandbox."""
    return sandbox.__dict__.setdefault("_model_lines_seen", {})


def _read_file_tool(sandbox: SandboxProtocol, args: dict[str, Any], max_chars: int) -> dict[str, Any]:
    path = args["path"]
    lines = sandbox.read_file(path).splitlines(keepends=True)
    start = max(1, int(args.get("offset") or 1))
    limit = max(1, int(args.get("limit") or len(lines) or 1))

    chunk: list[str] = []
    used = 0
    clipped = False
    for line in lines[start - 1 : start - 1 + limit]:
        if used + len(line) > max_chars:
            if not chunk:  # one line longer than the whole budget
                chunk.append(_truncate(line, max_chars))
                clipped = True
            break
        chunk.append(line)
        used += len(line)

    end = start + len(chunk) - 1
    if not clipped:
        seen = _lines_seen(sandbox).setdefault(posixpath.normpath(path), set())
        seen.update(range(start, end + 1))
    result: dict[str, Any] = {"path": path, "content": "".join(chunk), "total_lines": len(lines)}
    if end < len(lines):
        result["next_offset"] = end + 1
    return result


def _unread_lines(sandbox: SandboxProtocol, path: str, max_chars: int) -> int:
    """How many lines of an existing long file the model has not read yet."""
    try:
        existing = sandbox.read_file(path)
    except Exception:
        return 0  # new file
    if len(existing) <= max_chars:
        return 0
    seen = _lines_seen(sandbox).get(posixpath.normpath(path), set())
    return sum(1 for n in range(1, len(existing.splitlines()) + 1) if n not in seen)


def _syntax_tool_result(syntax: dict[str, Any], max_chars: int) -> dict[str, Any]:
    return {"ok": syntax["ok"], "output": _truncate(syntax.get("output", ""), max_chars)}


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

    args: dict[str, Any] = {} if parsed_args is None else parsed_args
    if not isinstance(args, dict):
        return json.dumps({"error": f"Tool arguments must be a JSON object, got {type(args).__name__}"})

    try:
        if name == "list_files":
            found = sandbox.list_files(args.get("path", "."))
            files, omitted = _limit_items(found, max_output_chars)
            result: Any = {"files": files}
            if omitted:
                result.update(truncated=True, total_files=len(found))
        elif name == "grep":
            found = sandbox.grep(
                args["pattern"],
                path=args.get("path", "."),
                max_results=min(max(1, int(args.get("max_results", 50))), _MAX_GREP_RESULTS),
            )
            matches, omitted = _limit_items(found, max_output_chars)
            result = {"matches": matches}
            if omitted:
                result.update(truncated=True, total_matches=len(found))
        elif name == "read_file":
            result = _read_file_tool(sandbox, args, max_output_chars)
        elif name == "write_file":
            path, content = args["path"], args["content"]
            unread = _unread_lines(sandbox, path, max_output_chars)
            if unread:
                return json.dumps(
                    {
                        "error": f"Not written: {unread} lines of {path} have not been read, so a full "
                        "overwrite could delete them. Read the rest with offset, or use apply_patch."
                    }
                )
            sandbox.write_file(path, content)
            _lines_seen(sandbox)[posixpath.normpath(path)] = set(range(1, len(content.splitlines()) + 1))
            syntax = sandbox.check_syntax([path]) if path.endswith(".py") else {"ok": True}
            result = {"written": True, "path": path, "syntax": _syntax_tool_result(syntax, max_output_chars)}
        elif name == "apply_patch":
            patch_res = sandbox.apply_patch(args["diff"])
            result = {**patch_res, "output": _truncate(patch_res["output"], max_output_chars)}
            if patch_res["applied"]:
                syntax = _check_changed_files(sandbox, _changed_paths(args["diff"]))
                result["syntax"] = _syntax_tool_result(syntax, max_output_chars)
        elif name in ("run_cmd", "exec"):
            timeout = min(max(1, int(args.get("timeout", 30))), _MAX_TOOL_TIMEOUT)
            res = sandbox.run_cmd(args["command"], timeout=timeout)
            result = {"exit_code": res["exit_code"], "output": _truncate(res["output"], max_output_chars)}
        elif name == "http_request":
            resp = sandbox.http_request(
                method=args["method"],
                path=args["path"],
                headers=args.get("headers"),
                body=args.get("body"),
                port=args.get("port"),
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
    sandbox_cls: type[DaytonaSandbox] | type[LocalFakeSandbox] = None,  # type: ignore[assignment]
    repo_url: str | None = None,
    local_dir: str | None = None,
    branch: str | None = None,
    patch_diff: str | None = None,
    file_overrides: dict[str, str] | None = None,
    setup_cmd: str | None = None,
    setup_timeout: int = 180,
    start_cmd: str | None = None,
    startup_timeout: float = 20.0,
    port: int = 8000,
    health_path: str = "/health",
    check_python_syntax: bool = True,
    on_event: EventCallback | None = None,
) -> Iterator[SandboxProtocol]:
    """Spin up a fresh, clean sandbox, apply ONLY the patch, verify syntax & boot.

    Enforces docs/SPEC.md L161 ("Clean state between fix and re-test") and L163
    ("Patch safety: syntax/boot check before re-testing").

    Use `setup_cmd` for dependencies, e.g. "pip install -r requirements.txt". It has
    its own timeout, so a slow install does not eat into `startup_timeout`.
    """
    if not (patch_diff and patch_diff.strip()) and not file_overrides:
        raise ValueError("Nothing to re-test: provide a non-empty patch_diff or file_overrides.")

    cls = sandbox_cls or DaytonaSandbox
    with cls(on_event=on_event) as sb:
        sb.load_repo(repo_url=repo_url, local_dir=local_dir, branch=branch)

        if patch_diff and patch_diff.strip():
            patch_res = sb.apply_patch(patch_diff)
            if not patch_res["applied"]:
                raise RuntimeError(f"Failed to apply patch in clean sandbox: {patch_res['output']}")

        if file_overrides:
            for rel_path, content in file_overrides.items():
                sb.write_file(rel_path, content)

        if check_python_syntax:
            # Only files we changed: an unrelated broken file must not reject a good patch.
            changed = _changed_paths(patch_diff or "") + list(file_overrides or {})
            syntax = _check_changed_files(sb, changed)
            if not syntax["ok"]:
                raise RuntimeError(f"Patched code failed Python syntax check:\n{syntax['output']}")

        if setup_cmd:
            setup = sb.run_cmd(setup_cmd, timeout=setup_timeout)
            if setup["exit_code"] != 0:
                raise RuntimeError(f"Setup command failed: {setup_cmd}\n{setup['output'][-4000:]}")

        if start_cmd:
            sb.start_app(start_cmd, port=port, health_path=health_path, startup_timeout=startup_timeout)

        yield sb


def _is_secret_filename(filename: str) -> bool:
    filename = filename.lower()  # Windows ignores case
    return filename == ".env" or (filename.startswith(".env.") and filename != ".env.example")


def _should_skip_file(rel_parts: tuple[str, ...], filename: str) -> bool:
    if any(part in _IGNORED_DIRS for part in rel_parts):
        return True
    if filename in _IGNORED_FILES or _is_secret_filename(filename):
        return True
    return False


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
    body: Any,
    port: int,
    timeout: int,
) -> dict[str, Any]:
    req_headers = dict(headers or {})
    body_str: str | None = None
    is_json = False
    if isinstance(body, str):
        body_str = body
        try:
            is_json = isinstance(json.loads(body), (dict, list))
        except ValueError:
            pass
    elif body is not None:
        body_str = json.dumps(body)
        is_json = True
    if is_json and not any(k.lower() == "content-type" for k in req_headers):
        req_headers["Content-Type"] = "application/json"

    path = path.strip()
    if path.startswith("//") or re.match(r"[a-zA-Z][a-zA-Z0-9+.-]*://", path):
        parts = urllib.parse.urlsplit(path)
        if parts.scheme.lower() != "http" or parts.hostname not in ("127.0.0.1", "localhost"):
            raise ValueError("http_request only reaches the target app: use a path such as /api/orders/1.")
        url = path
    else:
        normalized = path if path.startswith("/") else f"/{path}"
        url = f"http://127.0.0.1:{int(port)}{normalized}"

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


def _diff_headers(diff: str) -> list[tuple[str, str]]:
    """The (old, new) file names in a unified diff, exactly as written."""
    lines = diff.splitlines()
    return [
        (old[4:].split("\t")[0].strip(), new[4:].split("\t")[0].strip())
        for old, new in zip(lines, lines[1:])
        if old.startswith("--- ") and new.startswith("+++ ")
    ]


def _strip_level(diff: str) -> int:
    """1 for the usual a/ and b/ prefixes, 0 for plain paths (common from LLMs).

    Chosen up front: trying both could create a new file in the wrong folder.
    """
    prefixed = all(
        old.startswith(("a/", "/dev/null")) and new.startswith(("b/", "/dev/null")) for old, new in _diff_headers(diff)
    )
    return 1 if prefixed else 0


def _changed_paths(diff: str) -> list[str]:
    """Paths a unified diff creates or modifies, relative to the repo root."""
    strip = _strip_level(diff)
    return [new.split("/", strip)[-1] for _, new in _diff_headers(diff) if new != "/dev/null"]


def _check_changed_files(sandbox: SandboxProtocol, changed: list[str]) -> dict[str, Any]:
    existing = set(sandbox.list_files())
    names = {posixpath.normpath(p.replace("\\", "/")) for p in changed}
    return sandbox.check_syntax(sorted(names & existing))


def _apply_diff(run: Callable[[list[str]], dict[str, Any]], patch_path: str, strip: int) -> dict[str, Any]:
    """Apply a patch file completely or not at all."""
    git = ["git", "-c", "core.autocrlf=false", "apply", f"-p{strip}", "--whitespace=nowarn"]
    patch = ["patch", f"-p{strip}", "--forward", "--batch", "--no-backup-if-mismatch"]
    suffix = "" if strip == 1 else f" -p{strip}"
    errors: list[str] = []

    # git apply is all-or-nothing. --recount accepts wrong line counts in @@ headers,
    # which models often produce.
    for method, command in (
        (f"git apply{suffix}", [*git, patch_path]),
        (f"git apply{suffix} --recount", [*git, "--recount", patch_path]),
    ):
        res = run(command)
        if res["exit_code"] == 0:
            return {"applied": True, "method": method, "output": res["output"].strip()}
        errors.append(f"{method} failed:\n{res['output'].strip()}")

    # patch writes the hunks that match even when others fail, so do a dry run first.
    res = run([*patch, "--dry-run", "-i", patch_path])
    if res["exit_code"] == 0:
        res = run([*patch, "-i", patch_path])
    if res["exit_code"] == 0:
        return {"applied": True, "method": f"patch -p{strip}", "output": res["output"].strip()}
    errors.append(f"patch -p{strip} failed:\n{res['output'].strip()}")
    return {"applied": False, "method": "none", "output": "\n".join(errors)}


_EMPTY_PATCH = {"applied": False, "method": "none", "output": "The diff is empty, so nothing was changed."}


def _read_source_file(file_path: Path) -> bytes:
    """Read a file to copy into a sandbox, using LF line endings for text.

    A Windows checkout can have CRLF files, which LF diffs do not match.
    """
    data = file_path.read_bytes()
    return data if b"\0" in data else data.replace(b"\r\n", b"\n")


class DaytonaSandbox:
    """Real isolated Daytona cloud sandbox (SDK 2.x daytona.v0 API).

    Always use as a context manager (`with DaytonaSandbox() as sb:`) or call
    `sb.close()` in a `finally:` block so sandboxes are never leaked.
    """

    def __init__(
        self,
        on_event: EventCallback | None = None,
        daytona: Any | None = None,
        ttl_minutes: int = 60,
    ) -> None:
        self._on_event = on_event
        self._daytona = daytona or daytona_client()
        self._emit("sandbox_creating", {})
        self._closed = False
        self._app_command: str | None = None
        self._app_port: int = 8000
        self._health_path: str = "/health"
        self._startup_timeout: float = 20.0
        self._app_session_id: str | None = None
        self._app_cmd_id: str | None = None
        self._app_run_counter: int = 0

        # Backstop if close() never runs: deleted when idle, or after ttl_minutes at most.
        self._sandbox = self._daytona.v0.create(
            CreateSandboxFromSnapshotParams(ephemeral=True, auto_stop_interval=15, ttl_minutes=ttl_minutes)
        )
        self.id: str = str(self._sandbox.id)
        try:
            base_dir = (self._sandbox.get_work_dir() or "/home/daytona").rstrip("/")
        except BaseException:
            self.close()  # __exit__ does not run when __init__ fails
            raise
        self.workdir: str = f"{base_dir}/target"

        self._emit("sandbox_created", {"sandbox_id": self.id, "workdir": self.workdir})

    def __enter__(self) -> DaytonaSandbox:
        return self

    def __exit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        self.close()

    def _emit(self, event_type: str, data: dict[str, Any]) -> None:
        _emit_event(self._on_event, {"type": event_type, "sandbox_id": getattr(self, "id", None), **data})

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
            uploads.append(FileUpload(source=_read_source_file(file_path), destination=dst))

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
            "base": self.workdir,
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
            "base": self.workdir,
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
        """Apply a unified diff inside self.workdir, completely or not at all."""
        if not diff.strip():
            return dict(_EMPTY_PATCH)
        patch_path = "/tmp/sentinel_patch.diff"
        self._sandbox.fs.upload_file(_normalize_diff_text(diff).encode("utf-8"), patch_path)
        result = _apply_diff(lambda argv: self.run_cmd(shlex.join(argv), cwd=self.workdir), patch_path, _strip_level(diff))
        self._emit("patch_applied", {"applied": result["applied"], "method": result["method"]})
        return result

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
        # An old server still answering here would pass for the new one.
        free_by = time.monotonic() + 5
        while self._http_request("GET", health_path, port=port, timeout=3, emit_event=False).get("status", 0):
            if time.monotonic() > free_by:
                raise RuntimeError(f"Port {port} is already in use by another process in the sandbox.")
            time.sleep(0.5)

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
        body: Any = None,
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
        body: Any = None,
        port: int | None = None,
        timeout: int = 10,
    ) -> dict[str, Any]:
        """Run an HTTP request *inside* the sandbox against localhost:<port>."""
        return self._http_request(method, path, headers=headers, body=body, port=port, timeout=timeout)

    def close(self) -> None:
        if self._closed:
            return
        error: Exception | None = None
        for attempt in range(3):
            if attempt:
                time.sleep(attempt)
            try:
                self._daytona.v0.delete(self._sandbox)
            except Exception as exc:
                error = exc
                continue
            self._closed = True
            self._emit("sandbox_deleted", {"sandbox_id": self.id})
            return
        # Don't raise: that would hide the error that ended the `with` block.
        logger.error("Could not delete sandbox %s (it will expire on its own): %s", self.id, error)
        self._emit("sandbox_delete_failed", {"sandbox_id": self.id, "error": str(error)})


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Report a 3xx response itself instead of the page it points to."""

    def redirect_request(self, *args: Any, **kwargs: Any) -> None:
        return None


def _kill_process_tree(proc: subprocess.Popen[Any]) -> None:
    """Stop a process started with shell=True together with its children."""
    if os.name == "nt":
        if proc.poll() is None:
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)], capture_output=True)
    else:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


def _port_in_use(port: int) -> bool:
    with socket.socket() as sock:
        sock.settimeout(1)
        return sock.connect_ex(("127.0.0.1", port)) == 0


class LocalFakeSandbox:
    """Drop-in local fake sandbox matching SandboxProtocol.

    Lets Person 2 (Qwen agent harness) and Person 3 (target + exploit) develop
    and test offline in seconds without burning Daytona credits, then swap to
    DaytonaSandbox with a single class change.

    NOT a security boundary: run_cmd runs on this computer. API keys are kept out of
    its environment and the file tools stay inside workdir, but a shell command can
    still read other files. Use it with scripted commands, not a live model.
    """

    def __init__(self, on_event: EventCallback | None = None) -> None:
        self._on_event = on_event
        self.id: str = f"local-{uuid.uuid4().hex[:8]}"
        self._tmp = tempfile.TemporaryDirectory(prefix="sentinel-local-", ignore_cleanup_errors=True)
        self._root = Path(self._tmp.name).resolve()
        self.workdir: str = str(self._root / "target")
        os.makedirs(self.workdir, exist_ok=True)
        self._proc: subprocess.Popen[str] | None = None
        self._log_file = self._root / "app.log"
        self._env = self._build_env()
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
        _emit_event(self._on_event, {"type": event_type, "sandbox_id": self.id, **data})

    def _build_env(self) -> dict[str, str]:
        """Minimal environment for commands: no API keys, and python3 on every OS."""
        keep = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "COMSPEC", "PATHEXT", "LANG", "LC_ALL")
        env = {name: os.environ[name] for name in keep if name in os.environ}
        bin_dir, home = self._root / "bin", self._root / "home"
        bin_dir.mkdir()
        home.mkdir()
        if os.name == "nt":
            (bin_dir / "python3.cmd").write_text(f'@"{sys.executable}" %*\n', encoding="utf-8")
        path_dirs = [str(bin_dir), str(Path(sys.executable).parent), os.environ.get("PATH", "")]
        env["PATH"] = os.pathsep.join(path_dirs)
        env.update(HOME=str(home), USERPROFILE=str(home), TEMP=str(home), TMP=str(home), TMPDIR=str(home))
        env["PYTHONIOENCODING"] = "utf-8"
        return env

    def _resolve_path(self, path: str) -> Path:
        base = Path(self.workdir)
        target = (base / path).resolve()
        if not target.is_relative_to(base):
            raise ValueError(f"Path is outside the target repo: {path}")
        return target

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
            cmd = ["git", "-c", "core.autocrlf=false", "clone"]
            if branch:
                cmd += ["-b", branch]
            cmd += [repo_url, self.workdir]
            self._emit("repo_cloning", {"repo_url": repo_url, "branch": branch})
            try:
                subprocess.run(cmd, check=True, capture_output=True, text=True, stdin=subprocess.DEVNULL)
                self._emit("repo_loaded", {"source": "git", "repo_url": repo_url, "workdir": self.workdir})
                return self.workdir
            except (OSError, subprocess.CalledProcessError) as exc:
                detail = (getattr(exc, "stderr", "") or str(exc)).strip()
                self._emit("repo_clone_failed", {"repo_url": repo_url, "error": detail})
                if not local_dir:
                    raise RuntimeError(f"git clone failed in LocalFakeSandbox: {detail}") from exc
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
            dst.write_bytes(_read_source_file(file_path))
            shutil.copymode(file_path, dst)
        self._emit("repo_loaded", {"source": "local_copy", "workdir": self.workdir})
        return self.workdir

    def list_files(self, path: str = ".") -> list[str]:
        root = self._resolve_path(path)
        out: list[str] = []
        for file_path in sorted(root.rglob("*")):
            if not file_path.is_file():
                continue
            if _should_skip_file(file_path.relative_to(root).parts[:-1], file_path.name):
                continue
            out.append(file_path.relative_to(self.workdir).as_posix())
        return out

    def grep(self, pattern: str, path: str = ".", max_results: int = 50) -> list[dict[str, Any]]:
        root = self._resolve_path(path)
        try:
            rx = re.compile(pattern)
        except re.error:
            rx = re.compile(re.escape(pattern))

        matches: list[dict[str, Any]] = []
        files = [root] if root.is_file() else sorted(root.rglob("*"))
        targets = [
            (p, p.relative_to(self.workdir).as_posix())
            for p in files
            if p.is_file() and not _should_skip_file(p.relative_to(root).parts[:-1], p.name)
        ]
        for full, rel in targets:
            try:
                for lineno, line in enumerate(full.read_text(encoding="utf-8", errors="replace").splitlines(), 1):
                    hit = rx.search(line)
                    if hit:
                        matches.append({"file": rel, "line": lineno, "text": _clip(line, hit.start())})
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
        target.write_text(content, encoding="utf-8", newline="\n")
        self._emit("file_written", {"path": path, "bytes": len(content.encode("utf-8"))})

    def apply_patch(self, diff: str) -> dict[str, Any]:
        if not diff.strip():
            return dict(_EMPTY_PATCH)
        patch_file = self._root / "sentinel_patch.diff"
        patch_file.write_text(_normalize_diff_text(diff), encoding="utf-8", newline="\n")
        result = _apply_diff(self._run_argv, str(patch_file), _strip_level(diff))
        self._emit("patch_applied", {"applied": result["applied"], "method": result["method"]})
        return result

    def check_syntax(self, paths: list[str] | None = None) -> dict[str, Any]:
        if paths is None:
            py_files = [f for f in self.list_files() if f.endswith(".py")]
        else:
            py_files = [p for p in paths if p.endswith(".py")]

        if not py_files:
            return {"ok": True, "checked": [], "output": ""}

        res = self._run_argv([sys.executable, "-m", "py_compile", *py_files])
        ok = res["exit_code"] == 0
        self._emit("syntax_checked", {"ok": ok, "files": len(py_files)})
        return {"ok": ok, "checked": py_files, "output": res["output"].strip()}

    def run_cmd(
        self,
        command: str,
        cwd: str | None = None,
        timeout: int = 30,
    ) -> dict[str, Any]:
        proc = self._popen(command, cwd or self.workdir, stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        try:
            output, _ = proc.communicate(timeout=timeout)
        except subprocess.TimeoutExpired:
            _kill_process_tree(proc)
            raise
        return {"exit_code": proc.returncode, "output": output or ""}

    exec = run_cmd

    def _popen(self, command: str, cwd: str, **kwargs: Any) -> subprocess.Popen[str]:
        return subprocess.Popen(
            command,
            shell=True,
            cwd=cwd,
            env=self._env,
            stdin=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            start_new_session=os.name != "nt",  # lets _kill_process_tree reach the children
            **kwargs,
        )

    def _run_argv(self, argv: list[str]) -> dict[str, Any]:
        """Run a program without a shell, so paths need no quoting on any OS."""
        program = shutil.which(argv[0], path=self._env["PATH"])
        if not program:
            return {"exit_code": 127, "output": f"{argv[0]} is not installed"}
        proc = subprocess.run(
            [program, *argv[1:]],
            cwd=self.workdir,
            env=self._env,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=30,
        )
        return {"exit_code": proc.returncode, "output": proc.stdout or ""}

    def _stop_app(self) -> None:
        if self._proc:
            _kill_process_tree(self._proc)
        self._proc = None

    def start_app(
        self,
        command: str,
        port: int = 8000,
        health_path: str = "/health",
        startup_timeout: float = 15.0,
    ) -> bool:
        self._stop_app()
        # An old server still answering here would pass for the new one.
        free_by = time.monotonic() + 3
        while _port_in_use(port):
            if time.monotonic() > free_by:
                raise RuntimeError(f"Port {port} is already in use by another process.")
            time.sleep(0.2)
        self._app_command = command
        self._app_port = port
        self._health_path = health_path
        self._startup_timeout = startup_timeout

        with self._log_file.open("w", encoding="utf-8") as log_fh:
            self._proc = self._popen(command, self.workdir, stdout=log_fh, stderr=subprocess.STDOUT)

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

        self._stop_app()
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

    def _http_request(
        self,
        method: str,
        path: str,
        headers: dict[str, str] | None = None,
        body: Any = None,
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
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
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
        body: Any = None,
        port: int | None = None,
        timeout: int = 10,
    ) -> dict[str, Any]:
        """Run an HTTP request against the app on this computer."""
        return self._http_request(method, path, headers=headers, body=body, port=port, timeout=timeout)

    def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._stop_app()
        self._tmp.cleanup()
        self._emit("sandbox_deleted", {"sandbox_id": self.id})
