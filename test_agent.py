"""Offline checks for the agent's verdicts, the real sandbox and the dashboard. No keys needed.

Run: python -m unittest test_agent
"""
import unittest

from dashboard import translate
from harness import as_attacker, run_loop
from real_sandbox import DEMO_TARGET, local_sandbox
from run_agent import DEMO_SCRIPT, FAKE_SCRIPT, ScriptedLLM
from sandbox import FAKE_TARGET, FakeSandbox

BOB = {"Authorization": "Bearer tok-bob"}


def run(steps, factory=local_sandbox, target=DEMO_TARGET):
    events = []
    record = run_loop(ScriptedLLM(steps), "scripted", factory, target, on_event=events.append)
    return record, [item for event in events for item in translate(event)]


def with_patch(new_code):
    steps = list(DEMO_SCRIPT)
    steps[5] = ("apply_patch", {"path": "app.py", "old": "    return order\n", "new": new_code})
    return steps


def with_exploit(**changes):
    steps = list(DEMO_SCRIPT)
    report = steps[4][1]
    steps[4] = ("report_finding", {**report, "exploit": {**report["exploit"], **changes}})
    return steps


class VerdictTests(unittest.TestCase):
    def test_good_patch_is_fixed(self):
        record, shown = run(DEMO_SCRIPT)
        self.assertEqual((record["confirmed"], record["fixed"], record["after"]["status"]), (True, True, 403))
        self.assertEqual([e["phase"] for e in shown if e["type"] == "phase"],
                         ["sandbox", "find", "exploit", "patch", "retest"])
        self.assertEqual([e["status"] for e in shown if e["type"] == "verdict"], ["confirmed", "fixed"])
        self.assertEqual([e["leaked"] for e in shown if e["type"] == "http"], [True, False])
        self.assertIn("+    if order", next(e for e in shown if e["type"] == "patch")["diff"])
        self.assertEqual(shown[-1]["type"], "run_finished")

    def test_patch_that_breaks_the_app_is_not_fixed(self):
        for code in ("    raise HTTPException(500)\n",                   # nobody can read orders
                     "    if order_id == 2:\n        raise HTTPException(403)\n    return order\n"):  # bob cannot
            record, shown = run(with_patch(code))
            self.assertFalse(record["fixed"])
            self.assertIn("patch broke the app", record["stage"])
            self.assertEqual([e["status"] for e in shown if e["type"] == "verdict"], ["confirmed", "failed"])

    def test_patch_that_stops_the_app_starting_is_not_fixed(self):
        record, _ = run(with_patch("    return order\n\nraise SystemExit(1)\n"))
        self.assertFalse(record["fixed"])
        self.assertIn("would not start", record["stage"])

    def test_useless_patch_is_not_fixed(self):
        record, _ = run(with_patch("    return order  # checked\n"))
        self.assertEqual((record["fixed"], record["stage"]), (False, "patch did not block the exploit"))

    def test_reading_your_own_data_is_not_a_leak(self):
        record, _ = run(with_exploit(path="/api/orders/1"))
        self.assertFalse(record["confirmed"])
        for changes in ({"headers": {"Cookie": "session=tok-bob"}}, {"path": "/api/orders/2?token=tok%2Dbob"}):
            record, _ = run(with_exploit(**changes))
            self.assertFalse(record["confirmed"])
            self.assertIn("victim's own login", record["stage"])

    def test_exploit_is_always_sent_as_the_attacker(self):
        for name in ("Authorization", "authorization"):
            sent = as_attacker({"method": "GET", "path": "/api/orders/2", "headers": {name: BOB["Authorization"]}},
                               DEMO_TARGET)
            self.assertEqual(sent["headers"], DEMO_TARGET.attacker_headers)

    def test_bad_exploits_are_dropped(self):
        for changes in ({"path": "http://example.com/"}, {"path": ""}):
            self.assertFalse(run(with_exploit(**changes))[0]["confirmed"])

    def test_simulated_sandbox_still_works(self):
        self.assertTrue(run(FAKE_SCRIPT, FakeSandbox, FAKE_TARGET)[0]["fixed"])


if __name__ == "__main__":
    unittest.main()
