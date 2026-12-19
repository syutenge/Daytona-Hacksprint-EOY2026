"""Run the SentinelLoop agent end to end against the fake sandbox.

Run:  python run_agent.py            (uses the LLM in .env, DeepSeek by default)
      python run_agent.py --offline  (scripted model: no API key or credits, tests the harness only)

When Person 1's Daytona sandbox is ready, pass its class as the sandbox factory instead of FakeSandbox.
"""
import json
import sys
from types import SimpleNamespace as NS

from harness import run_loop
from sandbox import FAKE_TARGET, FakeSandbox


class ScriptedLLM:
    """Plays back fixed tool calls in the OpenAI response shape, so the loop runs without an API."""

    SCRIPT = [
        ("list_files", {"path": "."}),
        ("read_file", {"path": "app/main.py"}),
        ("report_finding", {"status": "found", "title": "Any user can read any order", "file": "app/main.py",
                            "route": "GET /api/orders/{order_id}", "severity": "high",
                            "hypothesis": "get_order never checks that the order belongs to the caller."}),
        ("http_request", {"method": "GET", "path": "/api/orders/2",
                          "headers": {"Authorization": "Bearer token-alice"}}),
        ("report_finding", {"status": "found", "impact": "Any customer can read every order and home address.",
                            "exploit": {"method": "GET", "path": "/api/orders/2",
                                        "headers": {"Authorization": "Bearer token-alice"}}}),
        ("apply_patch", {"path": "app/main.py", "old": "        raise HTTPException(404, \"no such order\")\n",
                         "new": "        raise HTTPException(404, \"no such order\")\n"
                                "    if order[\"owner\"] != user:\n"
                                "        raise HTTPException(403, \"not your order\")\n"}),
        ("run_cmd", {"cmd": "python -m py_compile app/main.py"}),
        ("report_finding", {"status": "found", "summary": "get_order now returns 403 unless the caller owns it."}),
    ]

    def __init__(self):
        self.turns = iter(enumerate(self.SCRIPT))
        self.chat = NS(completions=NS(create=self._create))

    def _create(self, **_):
        i, (name, args) = next(self.turns)
        call = NS(id=f"call_{i}", function=NS(name=name, arguments=json.dumps(args)))
        message = NS(content=None, tool_calls=[call])
        return NS(choices=[NS(message=message)], usage=NS(total_tokens=0))


def main():
    if "--offline" in sys.argv:
        client, model = ScriptedLLM(), "scripted"
    else:
        from common import LLM_MODEL, llm_client
        client, model = llm_client(), LLM_MODEL

    record = run_loop(client, model, FakeSandbox, FAKE_TARGET)

    print("\n=== result ===")
    print(f"stage:     {record.get('stage')}")
    print(f"confirmed: {record['confirmed']}  (exploit leaked victim data before the patch)")
    print(f"fixed:     {record['fixed']}  (same exploit blocked after the patch, in a clean sandbox)")
    if "before" in record:
        print(f"before:    HTTP {record['before']['status']}  {record['before']['body'][:120]}")
    if "after" in record:
        print(f"after:     HTTP {record['after']['status']}  {record['after']['body'][:120]}")
    if record.get("diff"):
        print("\n" + record["diff"])


if __name__ == "__main__":
    main()
