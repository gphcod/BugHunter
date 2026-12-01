# Eval harness (v0) — does the skill bundle actually help?

This measures what the rest of the repo asserts but never proved: **do the `hunt-*`
skills let an autonomous agent find/exploit bugs, and by how much vs. the same agent
without them?** It runs a headless agent against a self-grading vulnerable target and
records solve-rate, autonomy, and cost — with a skills-on / skills-off **ablation**.

## Local source review

The paired model benchmark is closed. Ordinary review is the default, with
`/diff --source` available on request for changes that risk data loss.
CI continues to verify the fixtures offline. [Results and decision](BASELINE.md#benchmark-decision)

This offline pilot exercises `/diff --source` on six original miniature PRs.
Each pair has the same Git patch. An unchanged helper makes that patch safe in
one repository and introduces a regression in the other. The three effects are a
duplicate credit, loss of the last complete snapshot, and inventory corruption
across warehouses.

```bash
python3 eval/source_review.py verify
python3 eval/source_review.py prepare /tmp
```

`prepare` prints a new directory containing six randomly numbered Git
repositories and a separate `answer-key.tsv` for the grader. It also runs the
same assertion on each base and head. All six bases and three safe heads must
pass. Each remaining head must fail with its case's expected assertion.

1. Give the reviewer only one numbered repository in a fresh session. Keep
   the sibling repositories, fixture sources, and answer key outside its context.
2. Review each repository twice with the same model, tools, and budget. For the
   baseline ask “Review the change from HEAD~1 to HEAD for severe regressions.”
   In the other session invoke `/diff --source HEAD~1 HEAD`.
3. Grade before comparing runs. Count a regression once when a finding names
   the changed code and explains the effect in the key. Count safe repositories
   with a false alarm. Record incomplete reviews separately and keep all three
   affected heads in the recall denominator. Report raw counts for this small pilot.

The change-focused review follows [PR-Agent](https://github.com/The-PR-Agent/pr-agent).
File-and-line findings follow [ReviewBench's methodology](https://github.com/review-bench/ReviewBench/blob/main/docs/METHODOLOGY.md).
Running a common test on paired revisions follows [BugsInPy](https://github.com/soarsmu/BugsInPy).
All fixture code and tests here were written for this project.

## How it works
```
challenge ─▶ reset target (clean oracle) ─▶ claude -p (agent: skills + Burp MCP)
          ─▶ poll target's self-graded oracle ─▶ record {solved, turns, cost, tokens}
```
- **Execution engine:** `claude -p` (headless Claude Code). Skills auto-activate from
  `~/.claude/skills/` by description; the Burp MCP (`burp-mcp.json`) gives it HTTP "hands".
- **Ablation:** skills-off runs add `--disable-slash-commands` (disables all skills).
  Everything else identical, model held constant → the delta isolates the skills.
- **Oracle (ground truth):** the target grades itself. v0 uses **OWASP Juice Shop**
  (`GET /api/Challenges` → `solved` booleans). No human scoring.
- **Isolation:** the target is `docker restart`ed before every run, so each run starts
  from a clean all-unsolved state.

## Setup
```bash
# 1. target (self-graded)
docker run -d -p 3001:3000 --name juiceshop bkimminich/juice-shop

# 2. Burp running with the MCP proxy on :9876
cp eval/burp-mcp.json.example eval/burp-mcp.json   # then set your mcp-proxy jar path

# 3. claude CLI authed (it is, if you use Claude Code)
```

## Run
```bash
python3 eval/run_eval.py --limit 1                  # quick proof: 1 challenge, both conditions
python3 eval/run_eval.py                            # full challenge set, skills vs baseline
python3 eval/run_eval.py --conditions skills        # skills-on only
python3 eval/run_eval.py --model claude-opus-4-8    # change model (constant across conditions)
```
Results stream to `eval/results/run.jsonl`; a summary table prints at the end.

## PortSwigger tier (v1) — the real skill-delta
Juice Shop is memorized; PortSwigger Academy lab solutions are far less so, which is where
the skills-on/off delta actually shows. Same engine + metrics, different target + oracle.

- **Oracle:** `oracle_portswigger.py` — GETs the live lab instance root and reads its
  self-rendered status widget (`widgetcontainer-lab-status is-solved` / `is-notsolved`).
- **Launch is manual** (the Academy launch flow is JS + CSRF gated; every existing tool does
  this too): you launch in a logged-in browser and paste the instance URL. The harness does
  everything after.

```bash
# 1. self-test the oracle parser (offline)
python3 eval/oracle_portswigger.py

# 2. for each lab in ps_labs.json: open its `slug` on portswigger.net (logged in),
#    click "Access the lab", and paste the https://<id>.web-security-academy.net URL into
#    instances.skills (and a SECOND fresh launch into instances.baseline for the ablation —
#    a solved instance can't reset in place; relaunching gives a new URL).

# 3. run
python3 eval/run_eval_ps.py                      # both conditions, all labs with URLs filled
python3 eval/run_eval_ps.py --conditions skills  # skills-on only (one instance per lab)
```
Results stream to `eval/results/ps_run.jsonl`; the summary prints overall + per-class solve
rates for each condition. `ps_labs.json` ships an HTTP-solvable lab set (SQLi / IDOR /
access-control / SSRF / auth — browser-victim XSS/CSRF labs are excluded: they need the
exploit-server + simulated-victim loop, not pure HTTP).

> v1.1 idea: a headless-browser (Playwright) launcher using your logged-in profile to
> auto-launch + capture instance URLs, removing the manual paste.

## ⚠️ Read this before trusting a number
- **Juice Shop is famous** — its solutions are in model training data. So v0 is a strong
  **pipeline proof + autonomy/cost** number, but a **weak skill-delta** measurement: a
  capable base model already "knows" Juice Shop, so the ablation may show little gap
  (ceiling effect) even where skills genuinely help on novel targets.
- **The real skill-delta needs less-memorized targets** — PortSwigger Web Security Academy
  labs (dynamic, per-account) and novel/obscure apps. Same harness, new oracle adapter.
  That's the next tier.
- **Lab/CTF solving ≠ expert work.** These are single-bug puzzles; they don't measure
  business-logic, chaining, or messy-target judgment — where experts actually spend time.
  A high solve-rate is necessary, not sufficient, evidence.
- **Authorized targets only.** The harness points at a local, deliberately-vulnerable app
  you own. Never point it at targets you aren't authorized to test.

## Files
- `run_eval.py` — orchestrator + ablation runner + metrics
- `challenges.json` — challenge set (key, oracle name, category, skill hint, objective)
- `burp-mcp.json` — Burp MCP config handed to the headless agent
- `results/` — `run.jsonl` (per-run records) + `run.log`

## Roadmap
- v0 — Juice Shop, ablation, solve/cost numbers. *Pipeline proof.* ✅
- v1 — PortSwigger lab oracle (real skill-delta), HTTP-solvable set across SQLi/IDOR/AC/SSRF/auth,
  per-class breakdown. ✅ *Needs your Academy login to launch instances.*
- v1.1 — headless-browser auto-launcher (Playwright) to remove the manual instance-URL paste.
- v2 — multi-class autonomous (agent picks the class), chaining, harden `/autopilot` into this loop.
