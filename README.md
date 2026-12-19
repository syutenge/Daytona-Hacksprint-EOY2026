# SentinelLoop

**ZAP tells you what might be wrong. SentinelLoop proves it, explains the blast radius, and hands you the patch.**

SentinelLoop is a security agent for code you own. It finds a vulnerability, proves it by running an exploit in an isolated sandbox, writes a patch, then re-runs the same exploit to show the patch works.

Built for the Daytona HackSprint, December 2026.

> **Status:** the full loop runs on the demo app in `target/` with a scripted model. It has not been run yet with a live AI model or on real Daytona.

## How it works

1. **Find:** Qwen reads the target's code and proposes one specific flaw.
2. **Prove:** an exploit runs in a Daytona sandbox. If no data leaks, the finding is dropped.
3. **Fix:** Qwen writes a minimal patch as a diff.
4. **Re-test:** the same exploit runs against the patched app in a clean sandbox and should now be blocked.

Our code, not the model, decides whether an exploit succeeded by checking the HTTP response.

The full plan, with agent design, build phases and demo notes, is in [docs/SPEC.md](docs/SPEC.md).

**MVP:** one seeded repo, one broken-access-control bug, the full loop, and a before/after in the terminal.

## Run it

Do the [setup](#setup) first.

```powershell
python run_agent.py --offline
```

This opens the dashboard and runs the whole loop with a scripted model, so it needs no keys. The demo app runs on your computer.

```powershell
python run_agent.py
```

This uses the AI model and Daytona. It needs `LLM_API_KEY` and `DAYTONA_API_KEY` in `.env`.

If port 8000 is taken, add `--port 8200`. For terminal output only, add `--no-dashboard`.

Run the tests (no keys needed):

```powershell
python -m unittest test_agent test_sandbox_regressions
```

## Sponsor tools

| Tool | Job |
| --- | --- |
| [Daytona](https://www.daytona.io/docs/) | Isolated sandboxes for exploits and patches |
| [Qwen Cloud](https://docs.qwencloud.com/) | Finds the bug, writes the exploit and the patch |
| [Nosana](https://learn.nosana.com/llm/) | Open-weight models on decentralised GPUs (planned) |
| [Alook](https://github.com/alookai/alook) | Hands confirmed findings to a teammate or agent (planned) |

## Setup

You need Git and Python 3.12. These commands are for Windows PowerShell.

```powershell
py -3.12 -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

On macOS or Linux, use `python3.12 -m venv .venv`, `source .venv/bin/activate` and `cp .env.example .env`.

Paste your keys into `.env`, then run the checks in order:

| Command | Checks |
| --- | --- |
| `python 00_check_setup.py` | Which keys are filled in |
| `python 01_qwen_hello.py` | Qwen answers |
| `python 02_daytona_run_code.py` | Daytona can create, use and delete a sandbox |
| `python 03_nosana_chat.py` | Nosana answers (optional for the MVP) |

Alook runs locally instead of using a key: see [04_alook.md](04_alook.md).

## Troubleshooting

- **Qwen rejects your key:** keys only work in the region that issued them. Match `QWEN_BASE_URL` to your key.
- **Daytona examples don't work:** SDK 2.x puts sandbox calls under `daytona.v0`, for example `daytona.v0.create()`. Older examples call `daytona.create()`.
- **A sandbox can't reach a site:** Daytona restricts internet access on Tiers 1 and 2. Test cloning the target repo early.

## Responsible use

Only run SentinelLoop against code and apps you own or have written permission to test. Exploits and patches run in sandboxes, never on your machine, and API keys are never sent to a sandbox.

## License

[MIT](LICENSE)
