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
The effect on detection in larger pull requests remains unmeasured.
