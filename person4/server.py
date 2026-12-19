"""Run:  python server.py     then open http://127.0.0.1:8000
No pip installs needed (Python 3.9+)."""
import argparse, json, os, queue, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

HERE = Path(__file__).resolve().parent


def load_env():
    f = HERE / ".env"
    if f.exists():
        for line in f.read_text(encoding="utf-8-sig").splitlines():
            if "=" in line and not line.lstrip().startswith("#"):
                k, v = line.split("=", 1)
                os.environ[k.strip()] = v.strip().strip("\"'")


load_env()
import integrations  # noqa: E402
from demo_events import EVENTS  # noqa: E402

lock = threading.Lock()
history, clients = [], []
run_id = 0


def publish(ev, only_run=None):
    global run_id
    with lock:
        if only_run is not None and only_run != run_id:
            return False
        if ev.get("type") == "run_started":
            run_id += 1
            history.clear()
        history.append(ev)
        for q in clients:
            q.put(ev)
        return run_id


def state():
    s = {}
    with lock:
        evs = list(history)
    for e in evs:
        t = e.get("type")
        if t == "run_started":
            s.update(repo=e.get("repo"), sample=bool(e.get("sample")))
        elif t == "http" and e.get("stage") in ("before", "after"):
            s[e["stage"]] = e
        elif t == "verdict":
            s["fixed"] = e.get("status") == "fixed"
            if e.get("status") == "confirmed":
                s["verdict"] = e
        elif t == "patch":
            s["patch"] = e
        elif t == "nosana" and e.get("status") == "done":
            s["summary"] = e.get("text", "")
    return s


def play_demo():
    current = None
    for wait, ev in EVENTS:
        if current is not None:
            time.sleep(wait)
        current = publish(ev, current)
        if current is False:  # a newer run started, stop replaying
            return


busy = set()


def integration(name, fn, key):
    with lock:
        if name in busy:
            return
        busy.add(name)
        rid = run_id
    publish({"type": name, "status": "working"})
    try:
        ev = {"type": name, "status": "done", key: fn(state())}
    except Exception as e:
        ev = {"type": name, "status": "error", "detail": str(e)}
        print(f"[{name}] {e}")
    finally:
        with lock:
            busy.discard(name)
    publish(ev, rid)


class H(BaseHTTPRequestHandler):
    def reply(self, code, body=b"{}", ctype="application/json"):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/":
            return self.reply(200, (HERE / "index.html").read_bytes(), "text/html; charset=utf-8")
        if self.path != "/stream":
            return self.reply(404)
        q = queue.Queue()
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.send_header("Cache-Control", "no-cache")
        self.end_headers()
        with lock:
            past = list(history)
            clients.append(q)
        try:
            self.wfile.write(b'data: {"type":"reset"}\n\n')
            for ev in past:
                self.wfile.write(b"data: " + json.dumps(ev).encode() + b"\n\n")
            self.wfile.flush()
            while True:
                try:
                    self.wfile.write(b"data: " + json.dumps(q.get(timeout=10)).encode() + b"\n\n")
                except queue.Empty:
                    self.wfile.write(b": ping\n\n")
                self.wfile.flush()
        except OSError:
            pass
        finally:
            with lock:
                clients.remove(q)

    def do_POST(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        if not self.headers.get("Content-Type", "").startswith("application/json"):
            return self.reply(415, b'{"error":"send application/json"}')
        if self.path == "/events":
            try:
                ev = json.loads(raw)
                assert isinstance(ev, dict) and isinstance(ev.get("type"), str)
            except (ValueError, AssertionError):
                return self.reply(400, b'{"error":"need a JSON object with a type"}')
            publish(ev)
            return self.reply(200)
        jobs = {"/demo": (play_demo, ()),
                "/alook": (integration, ("alook", integrations.send_to_alook, "seq")),
                "/nosana": (integration, ("nosana", integrations.ask_nosana, "text"))}
        if self.path not in jobs:
            return self.reply(404)
        fn, args = jobs[self.path]
        threading.Thread(target=fn, args=args, daemon=True).start()
        self.reply(202)

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    p.add_argument("--host", default="127.0.0.1", help="use 0.0.0.0 only if the loop runs on another laptop")
    p.add_argument("--port", type=int, default=8000)
    a = p.parse_args()
    ThreadingHTTPServer.daemon_threads = True
    print(f"UI ready: http://127.0.0.1:{a.port}   (Ctrl+C to stop)")
    try:
        ThreadingHTTPServer((a.host, a.port), H).serve_forever()
    except KeyboardInterrupt:
        pass
