"""A pretend run, so the UI can be built and rehearsed without the real loop.
Each item is (seconds to wait, event). The UI labels it as a sample run."""
LEAK = '{"id": 2, "email": "alice@example.test", "api_key": "demo-key-7f3a"}'
DIFF = """--- a/app.py
+++ b/app.py
@@ -21,4 +21,6 @@ def get_user(user_id):
     user = USERS.get(user_id)
+    if session.get("user_id") != user_id:
+        return jsonify(error="forbidden"), 403
     return jsonify(user)"""
EVENTS = [
    (0.2, dict(type="run_started", repo="vulnerable-demo-app", sample=True)),
    (0.5, dict(type="phase", phase="sandbox")),
    (0.9, dict(type="tool_call", tool="create_sandbox", detail="Daytona sandbox")),
    (0.9, dict(type="tool_call", tool="run_command", detail="git clone, then start the app")),
    (0.9, dict(type="tool_result", ok=True, detail="App is listening on port 5000")),
    (0.6, dict(type="phase", phase="find")),
    (0.9, dict(type="tool_call", tool="read_file", detail="app.py")),
    (1.2, dict(type="log", detail="/api/users/<id> returns any user with no ownership check")),
    (0.6, dict(type="phase", phase="exploit")),
    (1.0, dict(type="tool_call", tool="http_request", detail="GET /api/users/2 while logged in as user 1")),
    (0.7, dict(type="http", stage="before", request="GET /api/users/2", status=200, body=LEAK, leaked=True)),
    (0.8, dict(type="verdict", status="confirmed", title="Any user can read another user's API key", severity="High")),
    (0.8, dict(type="phase", phase="patch")),
    (1.3, dict(type="patch", file="app.py", diff=DIFF)),
    (0.8, dict(type="phase", phase="retest")),
    (1.0, dict(type="tool_call", tool="http_request", detail="Same request, patched app")),
    (0.7, dict(type="http", stage="after", request="GET /api/users/2", status=403, body='{"error": "forbidden"}', leaked=False)),
    (0.6, dict(type="verdict", status="fixed")),
    (0.3, dict(type="run_finished")),
]
