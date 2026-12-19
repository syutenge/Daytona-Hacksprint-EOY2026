# Step 4 (Alook): hand findings to a teammate or agent

Alook runs on your laptop, so there is no key to add to `.env`. This step is optional for the MVP.

You need Node.js 20.9 or newer and a coding agent that Alook supports, such as Codex or OpenCode. Alook connects to agents you already have and does not supply a model.

1. Run `npx @alook/app onboard` and follow the prompts.
2. Open http://localhost:15210.

Our planned use: when SentinelLoop confirms a finding, hand it over in Alook so someone can review the patch.

See the [Alook repo](https://github.com/alookai/alook) for current instructions.
