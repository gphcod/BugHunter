---
name: diff
description: "Compare recon snapshots with /diff target.com [--no-save]. For an opt-in second pass on a local change with data-loss risk, use /diff --source <base> [head]."
---

# /diff

## Local source review

Ordinary code review is the default for local changes. When the user invokes
this command with `--source` as the first argument, run only the following
second pass. For example, after reviewing a migration that replaces stored
data, run `/diff --source main HEAD`. The head defaults to `HEAD`. Both
arguments refer to commits in the current local repository.

1. Pass each revision as a literal argument to `git rev-parse --verify --end-of-options`
   with the `^{commit}` suffix. Use the returned commit IDs in subsequent commands.
   Compute their merge base and inspect the patch from that commit to the resolved
   head with `git diff --no-ext-diff --no-textconv <merge-base> <head> --`.
   Report an unresolved ref, missing common ancestor, or empty diff directly.
2. Start from changed behavior. Trace calls into unchanged helpers, database
   constraints, and callers in the **head revision** (`git show <head>:<path>`).
   Compare against the merge base to establish what the change introduced.
   Look for concrete consequences such as loss of durable data after a failed
   write, duplicate financial effects on retry, or a write reaching the wrong
   customer's records. Check where the wider system enforces each guarantee.

   For changes that move, replace, or delete user data, follow the operation down
   to the call that first changes the data, including Git commands issued by
   helpers. Identify what occupies the destination before that call, what the
   preflight check can see, and which copy would survive a successful operation.
   A clean Git status can omit ignored files. When switching trees, consider a
   path with local-only contents in the current tree that the destination
   revision tracks. Check the exact subcommand, flags and order used by the
   changed code, including whether a backup happens before the first write.

   If the outcome depends on tool behavior, try the smallest relevant case in
   a disposable directory. Put distinguishable contents in the two versions,
   exercise the same preflight and operation, then inspect the resulting bytes.
   For a reachable loss introduced by the change, report which contents are gone
   and whether a recovery copy exists. If the data survives, identify the guard
   or earlier write that preserved it.
3. Return one finding per distinct defect. Anchor it at a repository-relative
   file and line, identifying the revision if the line was deleted. State the
   triggering condition, the observed or inferred consequence, the supporting
   code, and an ordinary local regression assertion. Label tests as proposed or
   run and give the actual result for any test run.
4. List unresolved questions separately, naming the missing evidence. When the
   review produces no supported severe finding, say so and summarize coverage.
   Keep this mode local and read-only.

## Recon snapshots

With a target argument, show what changed since its last recon snapshot.

## What This Does

1. Reads the current recon manifest at `recon/<target>/manifest.json` (produced by
   `/recon` or `cbh recon`).
2. Compares it against the most recent snapshot in `recon/<target>/.snapshots/` using the
   deterministic diff engine (`engine/diff.py` / `cbh diff`) — no LLM judgment in the
   comparison itself.
3. Writes `recon/<target>/REGRESSION.md` and saves the current manifest as the new
   baseline snapshot (unless `--no-save`).
4. Triages the diff and routes you to the loaded `hunt-*` skills for whatever is new.

See the `regression-hunting` skill for the full workflow and cadence guidance.

## Usage

```
/diff target.com
/diff target.com --no-save     # dry run, don't advance the baseline
```

## Prerequisites

Run `/recon target.com` first (at least once before, and again now, so there's a current
manifest to diff). If no manifest exists yet, you'll be prompted to run recon.

## Under the Hood

```bash
cbh diff target.com
cbh diff target.com --no-save
cbh diff target.com --manifest /path/to/manifest.json   # explicit manifest path
```

## Output

```
REGRESSION DIFF: target.com
═══════════════════════════════════════

Baseline: 2026-01-01T00:00:00Z  →  Current: 2026-01-08T00:00:00Z

New assets (1) — untested, hunt first:
- beta.target.com

New ranked surface (1):
- https://api.target.com/v2/orders — P1 — hunt-idor

Tech-stack drift (1) — re-check tech-specific bug classes:
- api.target.com: [nginx] → [nginx, next.js]

Status changes (1) — a 403→200 flip often means a fix regressed:
- admin.target.com/internal: 403 → 200

New flagged secrets (0)
Removed assets (0)
```

## What to Do Next

Triage cheapest-signal first — see `regression-hunting` skill for the full rationale:

1. **New secrets** → verify immediately, before anything else.
2. **Status-code flips (403/401 → 200)** → re-test that exact path now; often a quick,
   high-confidence report (a fix regressed, or an auth gate was removed).
3. **New ranked surface** → `/hunt target.com --vuln-class <bug_classes from the diff>`.
4. **Tech-stack drift** → load the newly-applicable tech-specific `hunt-*` skill.
5. **New hosts with no ranked surface yet** → `/surface target.com` to rank them first.
6. **No signal at all** → the target hasn't moved; don't re-run the full hunt. Move to a
   different target, or widen recon before the next snapshot.

## First Run

If this is the first time `/diff` has been run on this target, there's no prior snapshot
to compare against — the current manifest just becomes the baseline. This is expected,
not an error. Signal starts appearing from the second run onward.

## Cadence

Best used on continuous-scope / retainer programs on a recurring schedule, or before any
second hunting session on a target you've touched before — see `regression-hunting`
skill.
