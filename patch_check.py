"""Before/after harness. Runs locally; swap `run_cmd`/server start for Daytona later.

Usage: python patch_check.py PATCH_FILE
Exit code 0 only if: exploit CONFIRMED before, BLOCKED after, and app still works.
"""
import json
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import httpx

import verify

ROOT = Path(__file__).parent
TARGET = ROOT / "target"


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def serve(directory: Path):
    port = free_port()
    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app:app", "--port", str(port), "--log-level", "error"],
        cwd=directory,
    )
    base = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            httpx.get(base + "/openapi.json", timeout=1)
            return proc, base
        except Exception:
            time.sleep(0.1)
    proc.kill()
    raise RuntimeError("target failed to start")


def exploit(base: str) -> dict:
    out = subprocess.run([sys.executable, str(ROOT / "exploit.py"), base],
                         capture_output=True, text=True, check=True)
    return json.loads(out.stdout.strip().splitlines()[-1])


def fresh_copy() -> Path:
    d = Path(tempfile.mkdtemp(prefix="sentinel-"))
    shutil.copytree(TARGET, d / "target")
    subprocess.run(["git", "init", "-q"], cwd=d / "target", check=True)
    subprocess.run(["git", "add", "-A"], cwd=d / "target", check=True)
    return d / "target"


def main(patch_path: str) -> int:
    patch = Path(patch_path).resolve()

    # BEFORE: unpatched
    d1 = fresh_copy()
    p1, b1 = serve(d1)
    try:
        before = exploit(b1)
    finally:
        p1.kill()
    v_before = verify.verdict(before)

    # AFTER: fresh clone + patch
    d2 = fresh_copy()
    ap = subprocess.run(["git", "apply", str(patch)], cwd=d2, capture_output=True, text=True)
    if ap.returncode != 0:
        print(f"PATCH DID NOT APPLY: {ap.stderr.strip()}")
        return 2
    p2, b2 = serve(d2)
    try:
        after = exploit(b2)
    finally:
        p2.kill()
    v_after = verify.verdict(after)
    works = verify.app_still_works(after)

    print(f"BEFORE: {v_before} (status {before['status']}) -> leaked: {before['body'][:90]}")
    print(f"PATCH : applied cleanly")
    print(f"AFTER : {v_after} (status {after['status']}); own order still readable: {works}")
    ok = v_before == "CONFIRMED" and v_after == "BLOCKED" and works
    print("RESULT:", "PASS - exploit proven, then blocked" if ok else "FAIL")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1]))
