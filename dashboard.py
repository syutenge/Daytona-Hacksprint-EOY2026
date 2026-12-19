"""Shows a run live on Person 4's dashboard: translates harness events and starts the server."""
from __future__ import annotations

import subprocess
import sys
import time
import urllib.request
from pathlib import Path

from person4 import emit as ui

SERVER = Path(__file__).resolve().parent / "person4" / "server.py"
PHASES = {"find": "find", "prove": "exploit", "fix": "patch"}


def translate(event: dict) -> list[dict]:
    """One harness event -> the dashboard events listed in person4/README.md."""
    kind = event["event"]
    if kind == "run_start":
        return [{"type": "run_started", "repo": event["target"]}]
    if kind == "sandbox_start":
        return [{"type": "phase", "phase": "sandbox" if event["stage"] == "before" else "retest"},
                {"type": "tool_call", "tool": "create_sandbox", "detail": "Clean copy of the app"}]
    if kind == "app_ready":
        return [{"type": "tool_result", "ok": True, "detail": "App is running"}]
    if kind == "phase_start":
        return [{"type": "phase", "phase": PHASES[event["phase"]]}]
    if kind == "thought":
        return [{"type": "log", "detail": event["text"][:300]}]
    if kind == "tool":
        args = event["args"] if isinstance(event["args"], dict) else {}
        if event["name"] == "http_request":
            detail = f"{args.get('method', '')} {args.get('path', '')}"
        else:
            detail = args.get("path") or args.get("pattern") or args.get("cmd") or args.get("title") or ""
        shown = [{"type": "tool_call", "tool": event["name"], "detail": detail}]
        if event["output"].startswith("error:"):
            shown.append({"type": "tool_result", "ok": False, "detail": event["output"][:300]})
        return shown
    if kind == "phase_end" and event["status"] != "found":
        return [{"type": "log", "detail": f"Gave up: {event['reason']}"}]
    if kind == "patch":
        return [{"type": "patch", "file": event["file"], "diff": event["diff"]}]
    if kind == "verdict":
        shown = [{"type": "http", **{k: event[k] for k in ("stage", "request", "status", "body", "leaked")}}]
        if event["stage"] == "after":
            shown.append({"type": "verdict", "status": "fixed" if event["fixed"] else "failed",
                          "detail": event["detail"]})
        elif event["leaked"]:
            shown.append({"type": "verdict", "status": "confirmed", "title": event["title"],
                          "severity": str(event["severity"]).capitalize()})
        return shown
    if kind == "run_error":
        return [{"type": "error", "detail": event["detail"]}]
    if kind == "run_end":
        stopped = [] if event["fixed"] else [{"type": "log", "detail": f"Result: {event['stage']}"}]
        return stopped + [{"type": "run_finished"}]
    return []


class Dashboard:
    """Uses a dashboard that is already open on the port, or starts one."""

    def __init__(self, port: int = 8000):
        self.url = f"http://127.0.0.1:{port}"
        self.server: subprocess.Popen | None = None
        self.working = self._is_ours()
        if not self.working:
            self.server = subprocess.Popen([sys.executable, str(SERVER), "--port", str(port)],
                                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            for _ in range(50):
                if self.server.poll() is not None:
                    break
                if self._is_ours():
                    self.working = True
                    break
                time.sleep(0.1)
        if not self.working:
            self.close()
            raise RuntimeError(f"The dashboard could not start on port {port}. Try --port 8200.")
        ui.URL = self.url + "/events"

    def _is_ours(self) -> bool:
        try:
            with urllib.request.urlopen(self.url, timeout=1) as page:
                return b"<title>Security loop</title>" in page.read()
        except OSError:
            return False

    def show(self, event: dict) -> None:
        for item in translate(event):
            if self.working:  # after one failure, stop trying so the run is not slowed down
                self.working = ui.emit(item["type"], **{k: v for k, v in item.items() if k != "type"})

    def close(self) -> None:
        if self.server and self.server.poll() is None:
            self.server.terminate()
            self.server.wait(timeout=5)
