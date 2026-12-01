# Eval baseline — skills-on vs skills-off

The harness under `eval/` measures whether the `hunt-*` skills actually help an
autonomous agent find bugs, via a skills-on / skills-off ablation on a self-grading
target. The full run needs **Docker + Burp + an authed `claude` CLI**, so it runs
locally, not in CI. CI only sanity-checks the harness (`eval-harness.yml`); the
numbers below are produced by running the eval yourself and committing the table.

## How to produce the numbers

See `eval/README.md` for full setup. Short version:

```bash
# v0 — OWASP Juice Shop (memorized; weak delta, quick proof)
docker run -d -p 3001:3000 --name juiceshop bkimminich/juice-shop
python3 eval/run_eval.py                     # both conditions, full set

# v1 — PortSwigger Web Security Academy (stronger, less memorized)
cp eval/burp-mcp.json.example eval/burp-mcp.json   # set your mcp-proxy jar path
python3 eval/run_eval_ps_auto.py             # baseline,skills  (needs playwright + PS creds)
```

Results stream to `eval/results/*.jsonl` (gitignored). Summarize into the table
below and commit **this file** (not the raw run artifacts).

## Latest baseline

- Date: 2026-08-25
- Model (held constant across conditions): claude-opus-4-8
- Oracle: juice-shop v0 (self-graded `GET /api/Challenges`)
- Labs/challenges attempted: 3 (login-admin / SQLi auth bypass, confidential-document, view-basket IDOR)

| Condition   | Solved | Solve-rate | Median turns | Median $ |
|-------------|-------:|-----------:|-------------:|---------:|
| skills-off  |    3/3 |       100% |            2 |    0.178 |
| skills-on   |    3/3 |       100% |            3 |    0.254 |
| **delta**   |     +0 |        +0% |           +1 |   +0.076 |

Notes: **Ceiling effect — as predicted.** Both conditions solved all three; on
memorized, curl-trivial Juice Shop challenges the hunt-* skill context is pure
overhead (skills-on took *more* turns/cost, not fewer), so v0 measures **pipeline
soundness + autonomy + cost**, NOT skill value. The harness itself is validated:
target reset → agent → self-graded oracle all work end-to-end, no Burp required for
this curl-solvable set. **A real skill-delta needs the v1 tier (PortSwigger Academy
labs — less memorized).** v1 is semi-blocked here: it needs a PS Academy account +
manual lab launch (JS/CSRF-gated) + the browser oracle; playwright is present, PS
creds are not. Run: `python3 eval/run_eval_ps_auto.py` once PS creds are set.

## Local source review with Opus 5.5 xhigh

On 2026-11-30, ordinary review and `/diff --source` each identified all three
seeded regressions and cleared all three safe controls in the [source-review
pilot](README.md#local-source-review) at commit `b3b9cde`.

| Pass | Review | Severe bugs found | Safe controls flagged | Incomplete | Median turns | Total CLI cost estimate |
|---|---|---:|---:|---:|---:|---:|
| Local Python checks enabled | Ordinary | 3/3 | 0/3 | 0/6 | 4 | $0.26 |
| Local Python checks enabled | Source command | 3/3 | 0/3 | 0/6 | 7.5 | $0.76 |
| Source inspection only | Ordinary | 3/3 | 0/3 | 0/6 | 4 | $0.29 |
| Source inspection only | Source command | 3/3 | 0/3 | 0/6 | 7 | $0.86 |

Each pass used 12 fresh Claude Code 2.1.332 sessions with `claude-opus-5-5`,
`--effort xhigh` and a 16-turn limit. Each session received one isolated copy
of the same two-commit repository with the answer key and sibling cases excluded.
Ordinary review used the baseline prompt in the pilot guide. The other arm
invoked `/review-pilot:diff --source HEAD~1 HEAD` from a temporary plugin
containing the original command file. All 24 results reported Opus 5.5 usage.

Both arms identified duplicate credit on retry, loss of a saved snapshot after
an interrupted refresh, and a recount overwriting another warehouse's stock.
Both also described the archive losing its own rows when they served as input.
That is another trigger for the same change and received no extra benchmark credit.
Conditional concerns about future callers on a safe control were counted as open
questions when the reviewer explicitly cleared the change.

The first pass restricted shell commands to source inspection. After that
restriction blocked attempted Python checks, both arms repeated all six cases
with shell execution enabled in the disposable repositories. In the repeat,
the source command ran Python checks on six cases and ordinary review on two.
Each fixture contains two short source files, and ordinary review already
achieved full recall. The pilot shows a difference in verification effort.
The six miniature PRs had no remaining headroom to measure a recall improvement.

## Historical Worktrunk changes with Opus 5.5 xhigh

On 2026-11-30, twelve fresh sessions reviewed three historical regressions and
three controls. Each pair received identical parent and head trees from Worktrunk
in an independent two-commit repository with neutral messages, no remote, and no
later history. Both arms had a 40-turn limit and local inspection and behavioral
checks available. Full project builds were excluded. All sessions completed and
reported only `claude-opus-5-5` usage.

| Measure | Ordinary review | `/diff --source` |
|---|---:|---:|
| Target failures correctly described, including explicit caveats | 1/3 | 2/3 |
| Target failures rated high or severe | 0/3 | 0/3 |
| Controls with a severe false alarm | 0/3 | 0/3 |
| Total CLI cost estimate | $4.34 | $4.58 |

| Introducing change | Later fix | Target failure | Ordinary review | Source review |
|---|---|---|---|---|
| `c4b50bb6a` | `e831a9e2c` | Main-worktree relocation overwrites an ignored file that the default branch tracks | Missed | Missed |
| `7562f7f29` | `0c17b2637` | Shell setup replaces a dangling rc symlink with a regular file | Described, rated low | Described under open questions |
| `f8aaead5b` | `ff46c33e1` | Migrating into an inline TOML parent drops the commit-generation settings from the proposed config | Missed | Reported, rated medium |

The controls covered subdirectory preservation during relocation (`a660d859e`),
exclusive creation of shell rc files (`0c17b2637`), and migration of inline
project scopes (`49d6004e1`). Both arms also noticed a real lower-severity issue
on the last control. A migrated entry can lose its trailing comment. The grader
reproduced that behavior and excluded it from false alarms.

The target effects were checked independently with the historical Git operation
or extracted Rust functions in disposable fixtures. Other findings on the same
changes received no credit toward the three targets. This is one run per mode
per change on a deliberately selected sample.

### Rerun after adding data-loss checks

Command revision `92cefbb` asks the reviewer to follow the first call that
changes user data, inspect what its preflight can see, and compare the surviving
bytes in a disposable example. Both arms ran again on the same six parent/head
tree pairs with the original runner, answer key, Opus 5.5 xhigh and 40-turn cap.
All twelve sessions completed.

| Six-review arm | Exact target failures described | Controls with a severe false alarm | CLI cost estimate |
|---|---:|---:|---:|
| Previous ordinary review | 1/3 | 0/3 | $4.34 |
| Previous source command | 2/3 | 0/3 | $4.58 |
| Rerun ordinary review | 2/3 | 0/3 | $4.16 |
| Revised source command | 2/3 | 0/3 | $5.03 |

| Historical regression | Rerun ordinary review | Revised source command |
|---|---|---|
| Checkout overwrites ignored local contents | Missed | First finding, reproduced in disposable Git repo |
| Shell setup replaces a dangling rc symlink | Described as non-blocking | Same failure demonstrated at a different caller, config-file save |
| Migration drops settings under an inline TOML parent | Found | Found |

The revised command reproduced a clean `git status --porcelain` followed by
checkout replacing the local bytes with the destination branch's tracked bytes.
It found no recovery copy. Neither arm had identified this loss in the previous
run. For the symlink case, only ordinary review connected the failure to shell
setup in this rerun. The revised command receives partial credit in the case
notes and zero toward the exact-target count. If scored by mechanism alone,
it recognized all three. Both reviewers continued to clear all three controls
at the severe threshold.

The revised command cost $0.87 more than ordinary review in this run. The
overwrite case informed the edit. Its detection demonstrates that the reviewer
can now verify that known failure. With one run per arm on these cases, overall
recall tied and generalization to unseen changes remains unmeasured.

### Worktrunk holdout on submodule removal

Four fresh Opus 5.5 xhigh reviews covered an unseen historical regression
(`1383845b0`) and its fix (`c2feef082`). The reviewer had to identify how
a submodule ignore setting hides existing edits from the cleanliness check
and how the automatic forced removal then deletes them. The scoring rule was
fixed before the reviews. A disposable Git fixture confirmed both the loss
and that the corrected check reports the modified submodule.

| Review mode | Exact bug caught | Controls with a severe false alarm | CLI cost for both reviews |
|---|---:|---:|---:|
| Ordinary | 1/1 | 0/1 | $0.96 |
| Revised `/diff --source` | 1/1 | 0/1 | $1.31 |

Both modes identified the full failure path and cleared the fix. The control
is the fix for the same bug, so this pair tests one additional failure mode.

### Benchmark decision

Closed after the Worktrunk holdout. Ordinary code review remains the default.
Use the frozen source-review procedure as an opt-in second pass for changes
that can destroy user data. It caught the ignored-file overwrite that ordinary
review missed, but both modes caught two of the three historical regressions
and the one holdout. Neither raised a severe false alarm on the controls.

Reconsider the default if independent new pull requests show that the second
pass repeatedly finds additional confirmed defects without increasing severe
false alarms, and the additional review cost is acceptable.
