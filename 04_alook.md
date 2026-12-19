# Step 4 (Alook): your team of AI agents

Alook runs on your own laptop. You set up agents and they work together in channels, like a group chat for your AI team.

## Start it

You need Node.js 22.12 or newer (`node --version`).

```
npx @alook/app onboard
```

Then open http://localhost:15210 in your browser.

## Redeem your credits

Sign up at alook.ai and use the code from the Alook credits slide (1 month of the Studio plan).

## Ideas for using Alook with the other sponsors

* Make a planner agent and a reviewer agent. Let them split your project into tasks.
* Ask an agent to write the Python, then run it safely with Daytona (`02_daytona_run_code.py`).
* Run the end-to-end sandbox smoke test (`python test_sandbox.py --local` or `python test_sandbox.py`) to verify the sandbox layer.
