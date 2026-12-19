"""Run the whole app: find a bug, prove it, patch it, re-test it, live on the dashboard.

    python run_agent.py            real AI model + real Daytona sandboxes (needs keys in .env)
    python run_agent.py --offline  scripted model + the demo app on this computer (no keys)

Options:
    --sandbox daytona|local|fake   where the demo app runs; fake only simulates it
    --no-dashboard                 terminal output only
    --port 8200                    use another port for the dashboard (default 8000)
"""
import argparse
import json
import sys
import webbrowser
from types import SimpleNamespace as NS

from harness import print_event, run_loop
from sandbox import FAKE_TARGET, FakeSandbox


def script(file: str, token: str, not_found: str) -> list[tuple[str, dict]]:
    """Fixed tool calls that solve the demo app, for running without an AI model."""
    exploit = {"method": "GET", "path": "/api/orders/2", "headers": {"Authorization": f"Bearer {token}"}}
    return [
        ("list_files", {"path": "."}),
        ("read_file", {"path": file}),
        ("report_finding", {"status": "found", "title": "Any user can read any order", "file": file,
                            "route": "GET /api/orders/{order_id}", "severity": "high",
                            "hypothesis": "get_order never checks that the order belongs to the caller."}),
        ("http_request", exploit),
        ("report_finding", {"status": "found", "exploit": exploit,
                            "impact": "Any customer can read every other customer's orders."}),
        ("apply_patch", {"path": file, "old": not_found,
                         "new": not_found + "    if order[\"owner\"] != user:\n"
                                "        raise HTTPException(403, \"not your order\")\n"}),
        ("run_cmd", {"cmd": f"python -m py_compile {file}"}),
        ("report_finding", {"status": "found", "summary": "get_order now returns 403 unless the caller owns it."}),
    ]


FAKE_SCRIPT = script("app/main.py", "token-alice", '        raise HTTPException(404, "no such order")\n')
DEMO_SCRIPT = script("app.py", "tok-alice", '        raise HTTPException(status_code=404, detail="not found")\n')


class ScriptedLLM:
    """Plays back fixed tool calls in the OpenAI response shape, so the loop runs without an API."""

    def __init__(self, steps: list[tuple[str, dict]]):
        self.turns = iter(enumerate(steps))
        self.chat = NS(completions=NS(create=self._create))

    def _create(self, **_):
        i, (name, args) = next(self.turns)
        call = NS(id=f"call_{i}", function=NS(name=name, arguments=json.dumps(args)))
        message = NS(content=None, tool_calls=[call])
        return NS(choices=[NS(message=message)], usage=NS(total_tokens=0))


def pick_sandbox(name: str):
    """Returns (sandbox factory, target, script for --offline)."""
    if name == "fake":
        return FakeSandbox, FAKE_TARGET, FAKE_SCRIPT
    from real_sandbox import DEMO_TARGET, daytona_sandbox, local_sandbox
    return (daytona_sandbox if name == "daytona" else local_sandbox), DEMO_TARGET, DEMO_SCRIPT


def print_result(record: dict) -> None:
    print("\n=== result ===")
    print(f"stage:     {record.get('stage')}")
    print(f"confirmed: {record['confirmed']}  (exploit leaked victim data before the patch)")
    print(f"fixed:     {record['fixed']}  (exploit blocked in a clean sandbox, and the app still works)")
    for when in ("before", "after"):
        if when in record:
            print(f"{when + ':':<11}HTTP {record[when]['status']}  {record[when]['body'][:120]}")
    if record.get("diff"):
        print("\n" + record["diff"])


def main() -> int:
    parser = argparse.ArgumentParser(description="Find, prove, fix and re-test a bug in the demo app.")
    parser.add_argument("--offline", action="store_true", help="scripted model, no AI key needed")
    parser.add_argument("--sandbox", choices=["daytona", "local", "fake"],
                        help="default: daytona, or local with --offline")
    parser.add_argument("--no-dashboard", action="store_true", help="terminal output only")
    parser.add_argument("--port", type=int, default=8000, help="dashboard port (default 8000)")
    args = parser.parse_args()
    place = args.sandbox or ("local" if args.offline else "daytona")
    if place == "local" and not args.offline:
        parser.error("--sandbox local runs commands on this computer, so it only works with --offline")

    from common import LLM_MODEL, ConfigError, llm_client, need
    factory, target, steps = pick_sandbox(place)
    try:
        client, model = (ScriptedLLM(steps), "scripted") if args.offline else (llm_client(), LLM_MODEL)
        if place == "daytona":
            need("DAYTONA_API_KEY")
    except ConfigError as e:
        sys.exit(f"\n{e}\nNo keys yet? Try: python run_agent.py --offline\n")

    board = None
    if not args.no_dashboard:
        from dashboard import Dashboard
        try:
            board = Dashboard(args.port)
        except RuntimeError as e:
            sys.exit(f"\n{e}\n")
        print(f"Dashboard: {board.url}")
        webbrowser.open(board.url)

    def on_event(event: dict) -> None:
        print_event(event)
        if board:
            board.show(event)

    try:
        try:
            record = run_loop(client, model, factory, target, on_event=on_event)
        except Exception as e:
            print(f"\nThe run stopped: {type(e).__name__}: {e}")
            record = None
        if record:
            print_result(record)
        if board and board.server:
            input("\nThe dashboard is still open. Press Enter to stop it. ")
    except (KeyboardInterrupt, EOFError):
        pass
    finally:
        if board:
            board.close()
    return 0 if record and record["fixed"] else 1


if __name__ == "__main__":
    sys.exit(main())
