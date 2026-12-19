# SentinelLoop — AI vulnerability finder & patcher (hackathon spec)

> **Setup notes (these override the text below):**
> - Daytona SDK 2.x uses `daytona.v0.create()`, not `daytona.create()`. Install it from `requirements.txt`.
> - Qwen settings come from `.env`. The default model is the hackathon kit's `qwen-plus`.

Dec 10, 2026 · @SYTE

## What it is

SentinelLoop is an autonomous security agent that finds a vulnerability, proves it's real by exploiting it in an isolated sandbox, writes the patch, and then re-runs the exploit to prove the patch works — all without touching your machine.

The one-line pitch: *"ZAP tells you what might be wrong. SentinelLoop proves it, explains the blast radius, and hands you the patch."*

You point it at a target you own (a Git repo, or a running app like OWASP Juice Shop). It spins up many Daytona sandboxes in parallel, each running a different Qwen-powered agent probing a different class of weakness. When an agent suspects a flaw, it doesn't just flag it — it runs an exploit inside its sandbox to confirm, generates a fix as a code diff, applies the fix in a fresh sandbox, and verifies the exploit now fails. The output is a ranked report where every finding comes with proof, an impact explanation, and a tested patch.

## Scope and MVP

**In scope (what we aim to ship):** one target type (a seeded Git repo), one vulnerability class (broken access control), the full find → prove → fix → re-test loop, and a clear before/after output. If time allows: 2–3 parallel sandboxes and an Alook hand-off.

**Out of scope (say no on the day):** scanning arbitrary live websites, multiple vulnerability classes, a polished web app, user accounts, persistence beyond the demo, and anything that needs tuning to look good.

**The MVP — the one thing that must work:** Qwen finds a seeded broken-access-control bug, an exploit runs in a Daytona sandbox and confirms it (real data comes back), Qwen writes a patch, the same exploit re-runs and is now blocked, and the terminal prints the before/after. If that single sequence runs end to end, you have a complete, demoable, judge-ready project. Build this first; treat everything else as a bonus.

## What makes it stand out

Traditional scanners (ZAP, Burp, Nikto, nuclei, the Kali suite) match known patterns and hand you a long list with no judgment. SentinelLoop's edge is everything a scanner structurally cannot do:

- **Business-logic bugs.** Scanners only catch known signatures (SQLi, XSS). They can't spot "a normal user can hit the admin refund endpoint by changing one ID." An LLM reading the code or API flow can. This is the single biggest gap in existing tools.
- **Exploit chaining.** Instead of 50 isolated issues, it reports the one attack *path* that strings several low-severity findings into a real breach — the narrative a human pentester charges for.
- **Proof-of-exploit, not just a flag.** Each finding is demonstrated live in a sandbox (data exfiltrated, privilege escalated). This kills false positives, the #1 complaint about scanners.
- **Auto-patch + re-test loop.** It generates the fix as a diff, applies it in a fresh sandbox, re-runs the exploit, and shows it now fails. No scanner closes the loop.
- **Context-aware triage.** It reads the repo and rates severity for *your* app ("this XSS is behind auth and internal — low" vs "this one is on the login page — critical"), not a generic CVSS score.
- **Plain-English report.** A founder-readable summary with the fix and the "so what," great for non-engineers.

The strategic framing: present it as a **fix engine**, not an attacker. Point it only at targets you own or have written permission to test. Judges and sponsors are wary of anything resembling a general-purpose attack tool, so the find → prove → patch → re-test loop keeps it firmly white-hat.

## How each sponsor fits

Projects must integrate sponsor products, so the design maps one real job to each:

- **Daytona** — the isolated sandboxes where exploits and patches run safely, many in parallel. The core of the project.
- **Qwen Cloud** — the model + agent layer. It's Alibaba's AI-native platform built for agents, with multi-modal access to Qwen and 150+ other model APIs. Use Qwen-Coder for finding bugs and writing patches, Qwen-VL for screenshot/UI targets, and its agent tooling to drive the loop.
- **Nosana** — decentralised GPU compute. Natural fit for hosting or running an open-weight Qwen model yourself, or for parallel GPU-heavy analysis. Gives you a clean story for "where the compute runs."
- **Alook** — the collaboration and hand-off layer. It brings your team and multiple AI agents (Claude Code, Cursor, Codex, and your own sandbox agents) together to share context and hand off work. Use it as the shared context bus between the orchestrator and the per-sandbox agents, and for the human-in-the-loop hand-off: when a finding is confirmed, hand it to a teammate (or another agent) through Alook to review the patch or open the PR.

Aim to use at least Daytona + Qwen Cloud deeply, with Nosana as the compute layer; weave Alook in once its role is clear. Judges reward integrations that matter, not logos bolted on.

## Competitive edge

Be honest about the landscape — it makes the pitch stronger, not weaker.

**Versus previous HackSprint teams.** Past winners built A/B-testing agents, web-app assistants, and decision-support systems — all the "detect → fix → deploy" loop shape that judges reward. None tackled security. You use the same proven, loved loop structure in an untouched problem space, with a more visceral before/after moment (an exploit that works, then doesn't). That's your realistic winning angle on the day.

**Versus industry.** Don't claim a world-first — the capability exists:

- **XBOW** runs autonomous pentests that find and validate exploits, topped the HackerOne leaderboard, and raised $120M. But it's closed, quote-only (no free trial), web-app focused, and enterprise-priced.
- **GitHub agentic Autofix** finds via CodeQL, writes a fix, re-validates, and opens a PR — but it's locked to GitHub + CodeQL, consumes paid AI credits, and is remediation-only (it doesn't prove exploitability).

**So our genuine differentiation is positioning, not novelty:** an *open, self-hostable, model-agnostic* security teammate. It runs on open-weight Qwen over decentralised Nosana GPU (no compute lock-in), keeps your code local via Alook (no sending your repo to a vendor), and loops a human or another agent (Claude Code, Cursor) into the fix through Alook. That combination — open, cheap, private, and collaborative — is something neither XBOW nor Copilot offers. For a hackathon judged on innovation, real-world value, and sponsor integration, that's the story that lands.

## End-to-end user flow

1. **Submit a target.** The user pastes a GitHub repo URL (or picks a running demo app). They optionally choose a scope: which vulnerability classes to hunt.
2. **Orchestrator plans.** A Qwen agent inspects the target (language, framework, entry points) and decides which probes to run and how many sandboxes to fan out.
3. **Parallel hunt.** N Daytona sandboxes spin up at once, each cloning the target and running one agent focused on one weakness class (auth, injection, access control, secrets, dependencies).
4. **Suspect → prove.** When an agent finds a candidate flaw, it writes and runs an exploit *inside its own sandbox*. If the exploit succeeds, the finding is confirmed with captured evidence (response, leaked data, shell output).
5. **Patch → re-test.** The agent generates a fix diff, applies it in a clean sandbox, re-runs the same exploit, and records that it now fails.
6. **Triage + rank.** The orchestrator collects all confirmed findings, de-duplicates, chains related ones into attack paths, and ranks by real impact.
7. **Report.** The user gets a live dashboard: each finding with its proof, severity, blast-radius explanation, and the tested patch — ready to copy or open as a PR.

## System architecture

A thin web frontend talks to an orchestrator, which fans work out to many Daytona sandboxes and collects their confirmed findings for a report. Qwen is the brain at three points: planning, hunting inside each sandbox, and triage.

*Diagram: Qwen plans, sandboxes prove, triage ranks (SentinelLoop architecture — fan-out to Daytona sandboxes)*

## Scalability: a system of systems

The design is a set of small, independent services that talk over a shared queue and results store — not one monolith. That's what makes it scale and what makes the "system of systems" story credible to judges.

- **Stateless orchestrator.** It only plans work and reads results. You can run several behind a load balancer; none holds state.
- **A job queue between planner and workers.** The orchestrator posts "probe target X for class Y" jobs; any free worker picks one up. Add workers to go faster — no code change.
- **Sandbox workers are disposable and horizontal.** Each worker owns one Daytona sandbox for one job, then tears it down. 5 workers or 500 is just a number; Daytona spins them up elastically.
- **Compute scales out via Nosana.** Heavy or open-weight-model workloads run on Nosana's decentralised GPU grid, so you add compute without provisioning your own servers.
- **Shared results store.** Workers write confirmed findings (exploit, evidence, diff, before/after) to one store; triage reads from it. Decoupled, so a slow worker never blocks the report.
- **Alook as the coordination plane.** Agents and humans share context and hand off through Alook, so the system can grow from one agent to a team of agents-plus-people without rewiring.

For the hackathon you run a tiny instance (1–3 workers). The point is that the same design runs at 1 or at 1,000 — which is exactly how commercial tools like XBOW run fleets of agents at machine speed.

## The find → prove → fix → re-test loop

This loop is the heart of the project and the thing no scanner does. It runs inside a single sandbox for one candidate finding:

1. **Find.** Qwen reads the relevant code or probes the running endpoint and proposes a specific hypothesis, e.g. "the `/api/orders/:id` route never checks ownership."
2. **Prove.** The agent writes a small exploit script and runs it in the sandbox. For the example: log in as user A, request user B's order, check whether the data comes back. Success = confirmed, with the response captured as evidence. Failure = discard the hypothesis (no false positive reaches the report).
3. **Fix.** Qwen generates a minimal patch as a diff — here, an ownership check on the route — and applies it to a fresh clone in the sandbox.
4. **Re-test.** The exact same exploit runs again against the patched code. It should now fail (403 instead of leaked data). The agent records both runs as before/after proof.
5. **Record.** The finding, the exploit, the evidence, the diff, and the before/after result are saved to the shared results store.

Why sandboxes matter here: running untrusted exploit code and applying arbitrary patches is exactly what you never want on your own machine. Each attempt is disposable and isolated, and many run at once — Daytona's core strength.

## Agent engineering: how the loop actually runs

The loop above is the *what*. This is the *how* — the harness that drives one agent inside one sandbox, plus the parts that quietly sink hackathon projects.

### The agent loop (ReAct style)

1. A system prompt sets the role, the available tools, the output contract, and the budget.
2. The model proposes a tool call (its “think + act”).
3. The harness runs that tool in the sandbox and appends the result to history.
4. Repeat until the model emits a done signal (e.g. `report_finding`) or hits a budget cap.

There are two nested loops: the **inner** loop runs one phase (find, or prove, or fix, or re-test); the **outer** orchestrator fans several agents across sandboxes in parallel.

### The harness (your Python controller)

Keep it dumb and deterministic — the model is the only smart part. It owns the message history, exposes the tools, parses tool calls, executes them against Daytona, feeds results back, enforces budgets, catches tool errors and returns them to the model, and emits events for the UI and Alook.

### Tools you give the agent

| Tool | Does | Backed by |
| --- | --- | --- |
| `run_cmd` | run a shell command in the sandbox | Daytona process exec |
| `read_file` | read a file | Daytona fs |
| `write_file` / `apply_patch` | write or patch a file | Daytona fs |
| `http_request` | call the running target app (the exploit step) | httpx |
| `list_files` / `grep` | locate code | Daytona fs |
| `report_finding` | emit a structured finding and end the phase | your harness |

### MCP vs direct function-calling

Daytona ships an MCP server, so any agent framework can drive sandboxes as MCP tools — clean, and it supports the “any agent” story (and plugging Claude Code / Cursor in via Alook). But for 90 minutes the fastest path is **Qwen Cloud’s OpenAI-compatible function-calling**: define the tools as JSON schemas, let the model emit `tool_calls`, you execute them. Start with direct function-calling; mention MCP as the scale path.

### Three REST surfaces (don’t confuse them)

1. **Qwen Cloud API** — the model, OpenAI-compatible `/chat/completions`.
2. **Your backend API** — FastAPI: `POST /scan` to start, `GET /findings`, and an SSE `/events` stream to the UI.
3. **The target app’s API** — what the exploit hits (`GET /api/orders/{id}`). This REST call *is* the proof step.

### Prompt engineering

- **System prompt:** role (“security agent testing an app you own”), the tools and when to use each, the output contract (end every phase with a `report_finding` JSON), and hard rules (only touch the target repo; one hypothesis at a time; prove before you claim).
- **One tight prompt per phase** (find / exploit / patch / re-test), not one mega-prompt — smaller is more reliable.
- **One few-shot example** of the exact find → exploit → report format you want.
- **Force structured output** (JSON tool args) so parsing never guesses.
- **Low temperature (0–0.2)** for a repeatable demo.
- **Ground it in real evidence** — give the model actual file contents and actual HTTP responses, not summaries. Real evidence keeps it honest.

### Context and history management

- One message thread per agent: system prompt + alternating tool-call / tool-result.
- **Chunking:** never dump the repo. Give the model a file list (a map) and let it request specific files; include only relevant files. Add `grep` for bigger repos; embeddings/RAG is the scale option and overkill for the seeded app.
- **Prune and summarize:** truncate or summarize long command logs and files once used, but keep the finding evidence verbatim. Stay under the context window with headroom.
- **Carry forward only what the next phase needs** (the confirmed bug + file path), not the whole transcript.

### What you’re probably missing (the parts that bite)

- **Budgets and stop conditions.** Give every agent a hard ceiling: max steps (8–12), a max-token cap, and a wall-clock timeout per phase (\~60s). Without them, a confused agent retries forever, burns your Qwen credits, and hangs the demo. Implement it as a counter in the harness loop that breaks and returns a “gave up” finding when exceeded.
- **Ground-truth verification.** The harness — not the model — parses the exploit’s HTTP response (did Bob’s order actually come back?) and sets `confirmed = true` itself. The model never gets to declare success. This is the single most important anti-hallucination control, and it’s your core differentiator versus a toy that just trusts the LLM.
- **Clean state between fix and re-test.** Re-clone the repo or spin a fresh sandbox for the re-test, apply only the patch, and restart the app. If you patch and re-test in the same dirtied process, you can’t trust the result — and a demo that lies is worse than no demo.
- **Error feedback loop.** Capture stderr, the exit code, and any stack trace from each tool call and append it as the model’s next observation, so it self-corrects instead of flying blind. Most of an agent’s “intelligence” in practice is just reacting to its own error output.
- **Patch safety.** Apply the fix as a unified diff (preferred) or a full-file rewrite, then run a syntax/boot check — does `uvicorn` still start? — before re-testing. A patch that breaks the app is not a fix, and you don’t want to discover that live.
- **Readiness checks.** Poll the target app’s port (retry `GET /` until it answers) before firing the exploit. Starting the server is asynchronous; without a readiness wait you’ll race it and get false failures.
- **Concurrency limits.** Cap simultaneous Qwen calls with a semaphore (3–5) so the parallel fan-out doesn’t trip rate limits or spike cost. More agents is only better up to the API’s limit.
- **Determinism and a cached fallback.** Pin the model string and temperature (0–0.2), and save one successful run’s output as a recorded clip. If the venue wifi dies mid-demo, you play the clip instead of losing the round.
- **Secrets boundary.** All API keys stay in the orchestrator process; never write them into the sandbox or the target repo. The sandbox runs untrusted code — it’s your isolation boundary, so treat anything inside it as hostile.
- **Observability.** Structured-log every step, tool call, and result; stream it to your UI and post the confirmed finding to Alook. It doubles as your debugging lifeline the moment something breaks live.

## Application building roadmap

Phases with a **gate** each — don’t start a phase until the previous gate passes. This is the dependency order; the clock times map to the 4-hour agenda in the build plan above.

1. **Phase 0 — Prep (before 2:30).** Create accounts and keys (Daytona, Qwen Cloud, Nosana, Alook); seed the target repo and push it to GitHub; set up the venv and install the SDKs; read the Daytona quickstart. **Gate:** `daytona.create()` returns a sandbox from your laptop and your Qwen key answers a hello-world call.
2. **Phase 1 — Spike (2:30–3:00).** One script: create a sandbox, clone the target, start the app, and fire a single `http_request` that confirms the leak — by hand, no LLM yet. **Gate:** you can exploit the bug through code and see Bob’s data come back.
3. **Phase 2 — The loop / MVP (3:00–4:00).** Wire the Qwen tool-calling harness and automate find → prove → fix → re-test, with the before/after printed. Add budgets and ground-truth verification from day one. **Gate:** the full loop runs end-to-end on the one seeded bug, unattended.
4. **Phase 3 — One stretch (4:00–4:20).** Pick exactly one: parallel sandboxes for the scale visual, an Alook hand-off of the finding, or a thin web view. **Gate:** the stretch works without breaking the MVP — if it wobbles, cut it.
5. **Phase 4 — Demo lock (4:20–4:30).** Rehearse the 3-minute run once, record the fallback clip, and assign who says what. **Gate:** you can deliver the demo start to finish without touching code.

**Beyond the hackathon (if you keep going):** add more vulnerability classes, point it at real repos, open an actual PR with the patch, bake snapshots and add retrieval/RAG for large codebases, and add auth, persistence, and a findings dashboard. None of this belongs in the 90 minutes — it’s the “where this goes next” slide for judges who ask.

## Tech stack

| Layer | Choice | Why |
| --- | --- | --- |
| Sandboxes | Daytona SDK (Python or TS) | Spin up isolated environments, run commands, clone repos, apply patches, expose preview URLs |
| LLM | Qwen (Qwen-Coder for code + patches; Qwen-VL optional for UI/screenshot targets) | Sponsor requirement; strong coding and reasoning |
| Orchestration | Python + asyncio (or a light agent framework) | Fan out N sandbox tasks in parallel, collect results |
| Backend | FastAPI | Thin API: accept target, stream progress, serve findings |
| Frontend | React + WebSocket/SSE | Live dashboard showing sandboxes working and findings landing |
| Targets | OWASP Juice Shop, DVWA, or a user repo | Deliberately vulnerable apps = reliable demo |

**How Qwen and Daytona split the work:** Daytona is the hands — it runs the code, the exploits, and the patches in isolation. Qwen is the brain — it decides what to probe, writes the exploit and the patch, and ranks severity (while the deterministic harness verifies from the HTTP response whether the exploit actually succeeded). Keep that separation clean in the pitch; it makes both sponsors' roles obvious.

## Libraries, install, and licensing

All core pieces are free and permissively licensed or used as a hosted service — none forces you to open-source your own code.

| Library / tool | Install | License | Notes |
| --- | --- | --- | --- |
| Daytona Python SDK | `pip install daytona` | Apache-2.0 | Permissive; the sandboxes themselves. Managed cloud or self-host. |
| OpenAI SDK (for Qwen Cloud) | `pip install openai` | MIT (SDK) | Qwen Cloud is OpenAI-compatible; point base\_url at its endpoint |
| Nosana CLI / SDK | `npm i -g @nosana/cli` / `npm i @nosana/sdk` | Open source | Post GPU jobs to the Nosana network; used as a service |
| Alook | self-host from GitHub (runs on `localhost:15210`) or alook.ai | Open source, local-first | Data stays on your machine; MCP-compatible, so agents connect cleanly |
| FastAPI + Uvicorn | `pip install fastapi uvicorn` | MIT | Thin backend / API |
| httpx | `pip install httpx` | BSD-3-Clause | HTTP calls to exploit the target |

**On the "don't expose our code" worry:** MIT, Apache-2.0, and BSD are *permissive* — you can use them in closed-source projects with no obligation to publish your code. The only copyleft risk is AGPL, which applies to Daytona's *server* if you self-host, modify it, and offer it to others over a network. You avoid that entirely by using Daytona's managed cloud (or the Apache-2.0 SDK as a client), which is what you'll do at the hackathon. Qwen Cloud and Nosana are used as hosted services, so their server licenses don't touch your code at all.

## The live demo for judges

The demo wins or loses it. Make the loop *visible*.

- **The hook (10 sec).** Split screen. Left: the exploit succeeds — you watch user data leak out of the target app. Qwen writes a patch. Right: the same exploit runs again and now fails. "We found it, proved it, fixed it, and proved the fix — in one sandbox."
- **The scale shot.** Show the dashboard with 5+ sandboxes lighting up in parallel, each hunting a different weakness class. This is the Daytona "wow."
- **The intelligence shot.** Open one finding and show the chained attack path and the plain-English blast-radius explanation. This is the Qwen "wow" and the thing ZAP can't produce.
- **The close.** "ZAP gives you a list. We give you proof and the patch."

Tips: pre-clone the target so you don't wait on network; rehearse the 2-minute version; have a recorded fallback clip in case live sandboxes are slow; keep one finding guaranteed to work (seed the target if needed).

## Build plan and scope

**Reality check from the agenda:** hacking runs 2:30–4:30 PM and that block includes the Daytona workshop and team formation. You get roughly **90 minutes of actual coding** and a **3-minute demo**. So the MVP is tiny on purpose: one seeded bug, the loop working, shown in a terminal. A web UI is optional — clean terminal output demos fine. Prep accounts and a target repo the night before if the rules allow.

1. **Night before (if allowed) — prep.** Create Daytona, Qwen Cloud, Nosana, and Alook accounts and API keys. Pick and seed the target repo with one obvious broken-access-control bug. Read the Daytona SDK quickstart. No app logic yet.
2. **2:30–3:00 — workshop + wire up.** During the workshop, get a Daytona sandbox to clone your repo, run a command, and return output. Confirm your Qwen Cloud key works. This is the foundation.
3. **3:00–4:00 — the one loop (the MVP).** Qwen-Coder: find → write exploit → run in sandbox → confirm → patch → re-test. Print a clear before/after: "exploit leaked order #123 → patch applied → exploit now blocked (403)." If this runs, you have a demo.
4. **4:00–4:20 — pick ONE stretch.** Either: 2–3 parallel sandboxes for the scale visual, OR an Alook hand-off of the finding, OR a thin web view. One only. Don't risk the working MVP.
5. **4:20–4:30 — lock the demo.** Rehearse the 3-minute run once. Record a screen clip as fallback. Decide who says what.

**Scope cuts if time is short:** drop multi-class fan-out and show one deep loop well; hardcode the target; skip the PR-opening step and just show the diff; fake-but-honest triage (rank by a simple rubric). The non-negotiable is the find → prove → fix → re-test loop working live on one real bug — that single moment is the whole pitch.

**Team split (if you have one):** one person owns Daytona plumbing, one owns the Qwen agent/prompts, one owns the frontend/demo. The sandbox spike must finish first, because everything depends on it.

## Hitting the judging criteria

Four criteria, and the design scores on each:

- **Completeness (shipped an MVP?).** The 90-minute MVP — one bug found, proven, patched, re-tested live — is a complete working loop, not a mockup. This is why scope is cut so hard: a finished small thing beats an unfinished big one.
- **Innovation.** The find → prove → fix → re-test loop is the novel part. Scanners flag; this one proves with a live exploit and verifies its own patch. Say that explicitly in the demo.
- **Real-life problem solving.** Security teams drown in scanner false positives and unprioritised findings. "Proof, blast radius, and a tested patch" is a real pain for real teams — lead with that in the first 20 seconds.
- **Sponsored product usage.** All four integrated with a clear job each: Daytona (sandboxes), Qwen Cloud (the agent), Nosana (GPU compute), Alook (hand-off). Name each one and what it does during the demo — judges are scoring for it directly.

Demo math: 3 minutes. Spend \~20s on the problem, \~90s on the live loop (the before/after moment), \~30s naming the sponsor roles, \~20s on the close. Rehearse it.
