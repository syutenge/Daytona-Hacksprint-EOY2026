# Pitch script (3 minutes)

Slides: https://claude.ai/artifact/NuZsyLFm4knDQDwTp7RgNB (private until shared). The same words are in the speaker notes.

Aim for 2:45 in rehearsal. The spare 15 seconds covers a slow sandbox.

**Before you walk on:** terminal open with large text, the run command already typed, the backup clip open in another window, slides on the cover.

## 1. Cover (0:00-0:05)

> Hi, we're [team name], and this is SentinelLoop.

## 2. Problem (0:05-0:30)

> Since September, Singapore has had three times as many reported cyber incidents a month as earlier this year.
>
> In November, the regulators warned about one simple way personal data leaks: a logged-in customer changes one number, and sees someone else's records.
>
> Scanners can miss that. What they give you is a long list of maybes to check by hand. So here's that exact flaw, and what we do about it.

## 3. Live demo (0:30-2:00)

Switch to the terminal. Talk while it runs, and match each line to what's on screen.

| When | Say |
| --- | --- |
| You start the run | SentinelLoop is reading the app's code now, looking for one specific flaw. |
| It names the bug | It thinks the orders page never checks who owns the order. A scanner would stop here. We attack it, safely, inside a sandbox. |
| Bob's data appears (**pause**) | And there's Bob's order, sent to Alice. So this is real. |
| The patch appears | Now it writes the fix: check that the order belongs to the person asking. |
| The re-test is blocked (**pause**) | Fresh sandbox, patched app, exact same attack. Blocked. |

**If it's slow:** "Each attack gets its own fresh machine, so we're waiting for one to start."

**If nothing has moved for 20 seconds:** play the clip and say "Here's the same run from earlier." Don't debug on stage.

## 4. How it works (2:00-2:30)

> Two sponsors make this work. Qwen does the thinking: it finds the flaw and writes the fix. Daytona does the proving: every attack runs in a throwaway sandbox, never on our laptops.
>
> And the AI doesn't get to say it succeeded. Our own code checks whether the data really came back.
>
> Next, Nosana lets us run open models on shared GPUs, and Alook hands each finding to a teammate.

If Nosana or Alook is working by demo time, say what it did in the run instead, and remove "Planned" from the slide.

## 5. Close (2:30-2:45)

> We planted this bug so you could see the whole loop live. Next, we point it at real repos and send each fix as a pull request.
>
> Scanners give you a list. We give you proof, and the patch. Thank you.

## Update before the demo

- [ ] Team name on the cover, the close and in the script
- [ ] Demo slide: real request, response and patch from your own run
- [ ] Every claim still matches what the demo does, especially the clean sandbox for the re-test
- [ ] Nosana and Alook wording
- [ ] Backup clip recorded and tested on the presenting laptop

## Sources for the problem slide

- **Three times:** [CSA media statement, 13 Nov 2026](https://www.csa.gov.sg/news-events/press-releases/media-statement-on-recent-reported-cyber-incidents/). It compares the monthly average since September with January to August. It counts reported **cyber incidents**, so don't say "data breaches tripled".
- **The flaw:** [PDPC and CSA joint advisory on insecure APIs, 12 Nov 2026](https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-16/). It calls this Broken Object Level Authorisation (BOLA) and says it is common. The advisory does not say it caused the recent incidents, so don't claim that.

## Likely questions

**Would this have stopped the Marina Bay Sands breach?**
We can't claim that. The regulators put that one down to a misconfigured API and weak default credentials, which is a different problem. Ours is the flaw where one customer can open another's records.

**How is this different from XBOW or GitHub Autofix?**
They're strong products, and we're not claiming to be first. We're building something open that you can run yourself, without being tied to one AI model.

**How do you know the AI isn't making it up?**
Our code checks the actual response. If the attack doesn't return Bob's data, the finding is dropped.

**Did you plant the bug?**
Yes, so the demo is repeatable. Real repos are the next step.

**Could someone use this to attack other people's sites?**
It's built for code you own: it needs the source, and the attacks run against a copy in a sandbox.

**What if the patch breaks the app?**
Planned answer, if the team builds it: we check that the app still starts before we re-test. Otherwise, say a wider test run is the next step.
