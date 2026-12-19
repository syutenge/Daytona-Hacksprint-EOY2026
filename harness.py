"""SentinelLoop agent harness: find -> prove -> fix -> re-test against one sandbox.

The model only proposes. This code runs every tool, enforces budgets, and decides on its own
whether an exploit leaked data (the model never gets to declare success).
Works with any OpenAI-compatible client (DeepSeek, Qwen Cloud, ...): see llm_client() in common.py.
"""
from __future__ import annotations

import difflib
import json
import os
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable

import prompts
from sandbox import HttpResult, Sandbox, Target

MAX_TOOL_OUTPUT = 4000  # characters of tool output fed back to the model per call
LLM_SLOTS = threading.BoundedSemaphore(int(os.getenv("LLM_MAX_CONCURRENCY", "4")))


# --- Tool schemas ---

def _fn(name: str, description: str, properties: dict, required: list[str]) -> dict:
    return {"type": "function", "function": {
        "name": name, "description": description,
        "parameters": {"type": "object", "properties": properties, "required": required},
    }}


_STR = {"type": "string"}
_STATUS = {"type": "string", "enum": ["found", "gave_up"]}

TOOLS = {
    "list_files": _fn("list_files", "List files under a directory of the target repo.",
                      {"path": {"type": "string", "description": "Directory, '.' for the repo root."}}, ["path"]),
    "read_file": _fn("read_file", "Read one file from the target repo.", {"path": _STR}, ["path"]),
    "grep": _fn("grep", "Search the target repo with a regular expression. Returns file:line: text hits.",
                {"pattern": _STR, "path": {"type": "string", "description": "Directory to search, '.' for all."}},
                ["pattern"]),
    "run_cmd": _fn("run_cmd", "Run a shell command in the sandbox, in the repo root.", {"cmd": _STR}, ["cmd"]),
    "http_request": _fn("http_request", "Send an HTTP request to the running target app.", {
        "method": {"type": "string", "enum": ["GET", "POST", "PUT", "PATCH", "DELETE"]},
        "path": {"type": "string", "description": "Path on the app, e.g. /api/orders/1"},
        "headers": {"type": "object", "additionalProperties": {"type": "string"}},
        "body": {"type": "string", "description": "Raw request body, if any."},
    }, ["method", "path"]),
    "apply_patch": _fn("apply_patch", "Replace an exact snippet of a file with new text. "
                       "'old' must appear exactly once in the file.",
                       {"path": _STR, "old": _STR, "new": _STR}, ["path", "old", "new"]),
}

EXPLOIT_SCHEMA = {"type": "object", "properties": {
    "method": {"type": "string"}, "path": {"type": "string"},
    "headers": {"type": "object", "additionalProperties": {"type": "string"}}, "body": {"type": "string"},
}, "required": ["method", "path"]}

REPORTS = {
    "find": _fn("report_finding", "Report the flaw you found and end the phase.", {
        "status": _STATUS, "title": _STR, "file": _STR, "route": _STR, "hypothesis": _STR,
        "severity": {"type": "string", "enum": ["low", "medium", "high", "critical"]}, "reason": _STR,
    }, ["status"]),
    "prove": _fn("report_finding", "Report the exploit that works and end the phase.", {
        "status": _STATUS, "exploit": EXPLOIT_SCHEMA, "impact": _STR, "reason": _STR,
    }, ["status"]),
    "fix": _fn("report_finding", "Report the patch you applied and end the phase.", {
        "status": _STATUS, "summary": _STR, "reason": _STR,
    }, ["status"]),
}

PHASES = {
    "find": (prompts.FIND, ["list_files", "read_file", "grep"]),
    "prove": (prompts.PROVE, ["read_file", "grep", "http_request"]),
    "fix": (prompts.FIX, ["read_file", "grep", "apply_patch", "run_cmd"]),
}


@dataclass
class Budget:
    max_steps: int = 10        # model turns per phase
    max_tokens: int = 60_000   # total tokens per phase
    max_seconds: float = 90    # wall clock per phase
    max_reply_tokens: int = 2048


@dataclass
class PhaseResult:
    phase: str
    status: str                # "found" | "gave_up"
    report: dict = field(default_factory=dict)
    steps: int = 0
    tokens: int = 0
    reason: str = ""


def print_event(event: dict) -> None:
    data = {k: v for k, v in event.items() if k != "event"}
    print(f"[{event['event']}] " + json.dumps(data, ensure_ascii=False)[:300])


class Agent:
    """Runs one phase at a time against one sandbox. Owns that phase's message history."""

    def __init__(self, client, model: str, sandbox: Sandbox, target: Target, budget: Budget | None = None,
                 on_event: Callable[[dict], None] = print_event, temperature: float = 0.1):
        self.client, self.model, self.sandbox, self.target = client, model, sandbox, target
        self.budget = budget or Budget()
        self.emit = lambda kind, **data: on_event({"event": kind, **data})
        self.temperature = temperature
        self.originals: dict[str, str] = {}  # file contents before the first patch, for the diff

    # --- the inner loop ---

    def run_phase(self, phase: str, **context) -> PhaseResult:
        template, tool_names = PHASES[phase]
        tools = [TOOLS[n] for n in tool_names] + [REPORTS[phase]]
        messages = [
            {"role": "system", "content": prompts.SYSTEM.format(
                briefing=self.target.briefing, max_steps=self.budget.max_steps)},
            {"role": "user", "content": template.format(**context)},
        ]
        result = PhaseResult(phase, "gave_up")
        started = time.monotonic()
        self.emit("phase_start", phase=phase)

        while True:
            if result.steps >= self.budget.max_steps:
                result.reason = f"step budget ({self.budget.max_steps}) used up"
                break
            if result.tokens >= self.budget.max_tokens:
                result.reason = f"token budget ({self.budget.max_tokens}) used up"
                break
            if time.monotonic() - started > self.budget.max_seconds:
                result.reason = f"time budget ({self.budget.max_seconds}s) used up"
                break

            result.steps += 1
            try:
                msg, used = self._call_llm(messages, tools)
            except Exception as e:  # network, auth, rate limit: stop this phase cleanly
                result.reason = f"LLM call failed: {type(e).__name__}: {e}"
                break
            result.tokens += used
            messages.append(_assistant_entry(msg))
            if msg.content:
                self.emit("thought", phase=phase, text=msg.content)

            if not msg.tool_calls:
                messages.append({"role": "user", "content":
                                 "Use a tool to continue. End the phase with report_finding."})
                continue

            report = None
            for call in msg.tool_calls:
                name = call.function.name
                try:
                    args = json.loads(call.function.arguments or "{}")
                except json.JSONDecodeError as e:
                    output = f"error: arguments were not valid JSON ({e}). Retry with valid JSON."
                else:
                    if name == "report_finding":
                        report = args
                        output = "recorded"
                    elif name not in tool_names:
                        output = f"error: '{name}' is not available in this phase. Use one of {tool_names}."
                    else:
                        output = self._run_tool(name, args)
                    self.emit("tool", phase=phase, name=name, args=args, output=output[:500])
                messages.append({"role": "tool", "tool_call_id": call.id, "content": output})

            if report is not None:
                result.report = report
                result.status = report.get("status", "found")
                result.reason = report.get("reason", "")
                break

        self.emit("phase_end", phase=phase, status=result.status, steps=result.steps,
                  tokens=result.tokens, reason=result.reason)
        return result

    def _call_llm(self, messages: list[dict], tools: list[dict]):
        with LLM_SLOTS:
            reply = self.client.chat.completions.create(
                model=self.model, messages=messages, tools=tools, tool_choice="auto",
                temperature=self.temperature, max_tokens=self.budget.max_reply_tokens,
            )
        used = getattr(reply.usage, "total_tokens", 0) or 0
        return reply.choices[0].message, used

    # --- tools: every error goes back to the model as text so it can correct itself ---

    def _run_tool(self, name: str, args: dict) -> str:
        sb = self.sandbox
        try:
            if name == "list_files":
                out = "\n".join(sb.list_files(args.get("path", "."))) or "(no files)"
            elif name == "read_file":
                out = sb.read_file(args["path"])
            elif name == "grep":
                out = "\n".join(sb.grep(args["pattern"], args.get("path", "."))) or "(no matches)"
            elif name == "run_cmd":
                r = sb.run_cmd(args["cmd"])
                out = f"exit code {r.exit_code}\nstdout:\n{r.stdout}\nstderr:\n{r.stderr}"
            elif name == "http_request":
                r = sb.http_request(args["method"], args["path"], args.get("headers"), args.get("body"))
                out = f"HTTP {r.status}\n{r.body}"
            elif name == "apply_patch":
                out = self._apply_patch(args["path"], args["old"], args["new"])
            else:
                out = f"error: unknown tool {name}"
        except Exception as e:
            out = f"error: {type(e).__name__}: {e}"
        if len(out) > MAX_TOOL_OUTPUT:
            out = out[:MAX_TOOL_OUTPUT] + f"\n... [truncated {len(out) - MAX_TOOL_OUTPUT} chars]"
        return out

    def _apply_patch(self, path: str, old: str, new: str) -> str:
        text = self.sandbox.read_file(path)
        count = text.count(old)
        if count != 1:
            return (f"error: 'old' appears {count} times in {path}; it must appear exactly once. "
                    "Read the file and copy a unique snippet exactly, including indentation.")
        self.originals.setdefault(path, text)
        self.sandbox.write_file(path, text.replace(old, new, 1))
        return f"patched {path}"

    def patched_files(self) -> dict[str, str]:
        return {p: self.sandbox.read_file(p) for p in self.originals}

    def diff(self) -> str:
        return "".join(
            "".join(difflib.unified_diff(old.splitlines(True), self.sandbox.read_file(p).splitlines(True),
                                         f"a/{p}", f"b/{p}"))
            for p, old in self.originals.items())


def _assistant_entry(msg) -> dict:
    entry = {"role": "assistant", "content": msg.content or ""}
    if msg.tool_calls:
        entry["tool_calls"] = [{"id": c.id, "type": "function",
                                "function": {"name": c.function.name, "arguments": c.function.arguments}}
                               for c in msg.tool_calls]
    reasoning = getattr(msg, "reasoning_content", None)  # DeepSeek thinking mode wants this sent back
    if reasoning:
        entry["reasoning_content"] = reasoning
    return entry


# --- Ground truth: the harness, not the model, judges the exploit ---

def as_attacker(exploit: dict, target: Target) -> dict | None:
    """The model's exploit, always sent with the attacker's own login.

    Returns None if it still uses the victim's login some other way: a victim reading
    their own data is not a leak.
    """
    headers = {k: v for k, v in (exploit.get("headers") or {}).items() if k.lower() != "authorization"}
    request = {"method": exploit["method"], "path": exploit["path"],
               "headers": {**headers, **target.attacker_headers}, "body": exploit.get("body")}
    text = urllib.parse.unquote(json.dumps(request))
    return None if any(secret in text for secret in target.victim_secrets) else request


def replay(sandbox: Sandbox, exploit: dict) -> HttpResult:
    try:
        return sandbox.http_request(exploit["method"], exploit["path"], exploit.get("headers"), exploit.get("body"))
    except Exception as e:  # e.g. an external URL, or the app died: never counts as a leak
        return HttpResult(0, f"{type(e).__name__}: {e}")


def leaked(result: HttpResult, target: Target) -> bool:
    return result.status == 200 and target.victim_marker in result.body


def broken_access(sandbox: Sandbox, target: Target) -> list[str]:
    """Normal use that no longer works. A patch that locks everyone out is not a fix."""
    problems = []
    for check in target.access_checks:
        result = replay(sandbox, {"method": "GET", "path": check.path, "headers": check.headers})
        if result.status != 200 or check.marker not in result.body:
            problems.append(f"{check.name}: HTTP {result.status}")
    return problems


# --- The outer loop for one finding ---

def run_loop(client, model: str, sandbox_factory: Callable[[], Sandbox], target: Target,
             budget: Budget | None = None, on_event: Callable[[dict], None] = print_event) -> dict:
    """find -> prove -> fix -> re-test. Returns a finding record; confirmed/fixed are set by the harness only."""
    emit = lambda kind, **data: on_event({"event": kind, **data})
    record = {"target": target.name, "model": model, "confirmed": False, "fixed": False}
    emit("run_start", target=target.name)
    try:
        _run_stages(record, client, model, sandbox_factory, target, budget, on_event, emit)
    except Exception as e:
        record["stage"] = f"stopped by an error: {type(e).__name__}: {e}"
        emit("run_error", detail=record["stage"])
        raise
    finally:
        emit("run_end", stage=record.get("stage", "stopped"), confirmed=record["confirmed"], fixed=record["fixed"])
    return record


def _run_stages(record: dict, client, model: str, sandbox_factory: Callable[[], Sandbox], target: Target,
                budget: Budget | None, on_event: Callable[[dict], None], emit: Callable) -> None:
    emit("sandbox_start", stage="before")
    sandbox = sandbox_factory()
    try:
        if not sandbox.start_app():
            record["stage"] = f"app would not start {getattr(sandbox, 'last_error', '')}".strip()
            return
        problems = broken_access(sandbox, target)
        if problems:
            record["stage"] = "app does not work before any patch: " + "; ".join(problems)
            return
        emit("app_ready", stage="before")
        agent = Agent(client, model, sandbox, target, budget, on_event)

        found = agent.run_phase("find")
        record["find"] = found.report
        if found.status != "found":
            record["stage"] = f"find gave up: {found.reason}"
            return

        ctx = {k: found.report.get(k, "?") for k in ("title", "file", "route", "hypothesis")}
        proved = agent.run_phase("prove", **ctx)
        exploit = proved.report.get("exploit")
        if proved.status != "found" or not exploit:
            record["stage"] = f"prove gave up: {proved.reason}"
            return
        if not isinstance(exploit, dict) or not exploit.get("method") or not exploit.get("path"):
            record["stage"] = "the reported exploit was incomplete: finding dropped"
            return
        exploit = as_attacker(exploit, target)
        if exploit is None:
            record["stage"] = "exploit used the victim's own login: finding dropped"
            return
        before = replay(sandbox, exploit)
        record.update(exploit=exploit, impact=proved.report.get("impact", ""),
                      before={"status": before.status, "body": before.body[:1000]},
                      confirmed=leaked(before, target))
        request = f"{exploit['method']} {exploit['path']}"
        emit("verdict", stage="before", status=before.status, leaked=record["confirmed"], request=request,
             body=before.body[:1000], title=ctx["title"], severity=found.report.get("severity", ""))
        if not record["confirmed"]:
            record["stage"] = "exploit did not leak data: finding dropped"
            return

        fixed = agent.run_phase("fix", **ctx, exploit=json.dumps(exploit))
        record["fix"] = fixed.report
        record["diff"] = agent.diff()
        if fixed.status != "found" or not agent.originals:
            record["stage"] = f"fix gave up: {fixed.reason or 'no patch applied'}"
            return
        patched = agent.patched_files()
        emit("patch", file=", ".join(patched), diff=record["diff"])
    finally:
        sandbox.close()

    # Re-test in a clean sandbox: fresh copy + only the patched files, then the same exploit again.
    emit("sandbox_start", stage="after")
    fresh = sandbox_factory()
    try:
        for path, content in patched.items():
            fresh.write_file(path, content)
        if not fresh.start_app():
            record["stage"] = f"patched app would not start {getattr(fresh, 'last_error', '')}".strip()
            return
        emit("app_ready", stage="after")
        after = replay(fresh, exploit)
        still_leaks = leaked(after, target)
        problems = broken_access(fresh, target)
        record["after"] = {"status": after.status, "body": after.body[:1000]}
        record["broken"] = problems
        record["fixed"] = after.status != 0 and not still_leaks and not problems
        if still_leaks:
            record["stage"] = "patch did not block the exploit"
        elif not record["fixed"]:
            record["stage"] = "patch broke the app: " + ("; ".join(problems) or after.body)
        else:
            record["stage"] = "fixed"
        emit("verdict", stage="after", status=after.status, leaked=still_leaks, fixed=record["fixed"],
             request=request, body=after.body[:1000], detail=record["stage"])
    finally:
        fresh.close()
