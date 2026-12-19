"""Person 2: copy this file next to your loop, then call emit(...).
It never raises and never blocks the loop for more than 1 second."""
import json, os, urllib.request

URL = os.environ.get("UI_URL", "http://127.0.0.1:8000") + "/events"


def emit(type, **data):
    try:
        body = json.dumps({"type": type, **data}, default=str).encode("utf-8")
        req = urllib.request.Request(URL, body, {"Content-Type": "application/json"})
        urllib.request.urlopen(req, timeout=1).close()
        return True
    except Exception as e:
        print(f"[emit] UI not reached: {e}")
        return False
