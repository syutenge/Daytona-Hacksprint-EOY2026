"""Alook hand-off and Nosana call. Python standard library only."""
import json, os, urllib.error, urllib.request, uuid

UA = "hacksprint-person4/1.0"


def _post(url, body, headers, timeout):
    req = urllib.request.Request(url, json.dumps(body).encode("utf-8"),
                                 {"Content-Type": "application/json", "User-Agent": UA, **headers})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"HTTP {e.code}: {e.read().decode('utf-8', 'replace')[:300]}") from None
    except (urllib.error.URLError, TimeoutError) as e:
        raise RuntimeError(f"Could not connect: {e}") from None


def _need(name):
    v = os.environ.get(name, "").strip()
    if not v:
        raise RuntimeError(f"{name} is empty in the .env file")
    return v


def report(state):
    """Turn the finished run into a short message."""
    v, p = state.get("verdict", {}), state.get("patch", {})
    b, a = state.get("before", {}), state.get("after", {})
    sample = "[SAMPLE RUN] " if state.get("sample") else ""
    fixed = state.get("fixed", False)
    lines = [f"{sample}Security finding: {v.get('title', 'Untitled')} ({v.get('severity', 'severity not set')})",
             f"Repo: {state.get('repo', 'unknown')}",
             f"Request: {b.get('request', 'n/a')}",
             f"Before patch: HTTP {b.get('status', 'n/a')}, data leaked: {'yes' if b.get('leaked') else 'no'}",
             f"After patch: HTTP {a.get('status', 'n/a')}, data leaked: {'yes' if a.get('leaked') else 'no'}" if a else "After patch: not tested",
             f"Re-test passed: {'yes' if fixed else 'no'}"]
    if state.get("summary"):
        lines += ["", "Summary (Qwen on a Nosana GPU): " + state["summary"][:900]]
    if p:
        lines += ["", f"Patch for {p.get('file', '')}:", "```diff", p.get("diff", "")[:1600], "```"]
    lines += ["", "Please review this patch and reply with approve or the changes you want."]
    return "\n".join(lines)


def send_to_alook(state):
    bot = os.environ.get("ALOOK_BOT", "").strip()
    content = ((bot + " ") if bot else "") + report(state)
    base = os.environ.get("ALOOK_SERVER_URL", "").strip().rstrip("/") or "https://alook.ai"
    result = _post(base + "/api/community/automation/messages",
                   {"target": _need("ALOOK_TARGET"), "as": "me", "content": content[:4000], "nonce": str(uuid.uuid4())},
                   {"Authorization": "Bearer " + _need("ALOOK_ACCESS_CODE")}, 30)
    if result.get("state") != "sent":
        raise RuntimeError(f"Alook did not send it: {result}")
    return result.get("seq", "")


def ask_nosana(state):
    """Ask Qwen, running on the Nosana GPU, for a plain-English summary."""
    key = os.environ.get("NOSANA_API_KEY", "").strip()
    base = _need("NOSANA_URL").rstrip("/")
    base = base[:-3] if base.endswith("/v1") else base
    out = _post(base + "/v1/chat/completions",
                {"model": _need("NOSANA_MODEL"), "temperature": 0.2, "max_tokens": 2000,
                 "reasoning_effort": "none",
                 "messages": [{"role": "user", "content":
                               "In two short sentences for a non-technical manager, explain this security finding "
                               "and whether the fix worked. Use only these facts:\n\n" + report({**state, "summary": ""})}]},
                {"Authorization": "Bearer " + key} if key else {}, 90)
    text = (out["choices"][0]["message"].get("content") or "").split("</think>")[-1].strip()
    if not text:
        raise RuntimeError("The model returned an empty answer")
    return text
