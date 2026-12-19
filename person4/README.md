# Person 4: UI, Alook, Nosana

Run `python server.py`, then open http://127.0.0.1:8000. No pip installs.

`python run_agent.py` in the main folder starts this dashboard itself and sends it live events (see `dashboard.py`).

## Sending events from other code

Copy `emit.py` next to the loop, then:

```python
from emit import emit

emit("run_started", repo="our-target-app")
emit("phase", phase="sandbox")      # sandbox, find, exploit, patch, retest
emit("tool_call", tool="http_request", detail="GET /api/users/2")
emit("tool_result", ok=True, detail="App is running")
emit("http", stage="before", request="GET /api/users/2", status=200, body=response_text, leaked=True)
emit("verdict", status="confirmed", title="Any user can read another user's API key", severity="High")
emit("patch", file="app.py", diff=diff_text)
emit("http", stage="after", request="GET /api/users/2", status=403, body=response_text, leaked=False)
emit("verdict", status="fixed")     # or status="failed", detail="why"
emit("run_finished")
emit("error", detail="what broke")
```

`leaked` and `verdict` must come from Person 3's check, not from what the model says.

## Files

- `server.py`: web server and live event stream
- `index.html`: the screen
- `integrations.py`: Alook message and Nosana call
- `demo_events.py`: sample run for rehearsing (labelled "Sample run" on screen)
- `nosana-job.json`: Nosana's own Qwen 3.5 9B template
- `.env.example`: copy to `.env`; never commit `.env`
