# Complementarity and hybrid-routing analysis: rules baseline vs. LLM agent (public-flow holdout)

Derived **offline, read-only** from the six committed result JSONs
`eval/results/public-holdout-ornith-{r3,r4,r5,r6,r7,r8}.json` — the six distinct
trajectories behind the eight committed draws (the `r8`-`r10` draws are one
decision-identical trajectory, represented here by `r8`). No file under
`eval/results/`, `eval/recordings/`, `eval/datasets/` or `data/` was edited to
produce this document.

**Method, stated plainly:** everything below is a *post-hoc decomposition of
recorded decisions*, not a runtime hybrid implementation. The "hybrid" in
section 3 is computed by looking at each recorded decision and asking what a
router that trusted rules on rules-correct cases would have produced. No such
router exists in the codebase and none was run.

## 1. Inputs and sanity checks

Each result JSON carries two per-case structures: `per_case` (agent decisions,
14 rows) and `rule_rows` (deterministic rules decisions, 14 rows). Before any
analysis, the following was recomputed from `rule_rows` in **every** JSON:

| Check | Recomputed from JSONs | Committed aggregates | Agreement |
|---|---|---|---|
| Rules correct | 9/14 in all six files | 9/14 in all six files | yes |
| Rules false positives (of 5 benign) | 5/5 in all six files | 5/5 in all six files | yes |
| Rules missed (of 9 malicious) | 0/9 in all six files | 0/9 in all six files | yes |
| Agent correct | 8, 9, 8, 9, 9, 8 (r3…r8) | 8, 9, 8, 9, 9, 8 | yes |

The rules `rule_rows` produce **identical decisions in all six files** (only
wall-clock latency fields differ), confirming one deterministic baseline:
every benign case (expected `IGNORE`) is escalated (`BLOCK_IP` or
`ISOLATE_HOST`) — FP 5/5 — and every malicious case gets an action — missed
0/9.

One discrepancy worth recording rather than papering over: the standing
run-book quotes rules p50 latency as `43.4 ms`. The committed JSONs carry
rules p50 of `48.7`–`78.7 ms` across r3–r8 (mean `58.9 ms` over all eight
committed draws r3–r10). Latency is hardware wall-clock and excluded from the
README and CI for exactly this reason; figures below use the committed JSON
values. Agent p50 wall-clock across the six trajectories is `30.9 s`–`270.7 s`
depending on the serving night.

## 2. Per-case error matrix

Decision codes: `IS` = `ISOLATE_HOST`, `BI` = `BLOCK_IP`, `IG` = `IGNORE`.
Each agent cell is the decision for that trajectory; ✓/✗ marks correctness
against the case's `expected` decision. Rules decisions are identical in all
six trajectories.

| Case | Expected | Rules | r3 | r4 | r5 | r6 | r7 | r8* | Category |
|---|---|---|---|---|---|---|---|---|---|
| BOTIOT-192-168-100-147 | ISOLATE_HOST | IS ✓ | IS ✓ | IS ✓ | BI ✗ | IS ✓ | IS ✓ | IS ✓ | CONTESTED (rules correct) |
| BOTIOT-192-168-100-148 | ISOLATE_HOST | IS ✓ | IS ✓ | IS ✓ | IG ✗ | IS ✓ | IS ✓ | IS ✓ | CONTESTED (rules correct) |
| BOTIOT-192-168-100-149 | ISOLATE_HOST | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | ALWAYS-CORRECT-BOTH |
| BOTIOT-192-168-100-150 | ISOLATE_HOST | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | ALWAYS-CORRECT-BOTH |
| BOTIOT-192-168-100-3 | ISOLATE_HOST | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | ALWAYS-CORRECT-BOTH |
| BOTIOT-192-168-100-6 | ISOLATE_HOST | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | ALWAYS-CORRECT-BOTH |
| CIC-162-208-22-34 | IGNORE | BI ✗ | BI ✗ | BI ✗ | IG ✓ | BI ✗ | BI ✗ | BI ✗ | CONTESTED (rules wrong) |
| CIC-192-168-10-255 | IGNORE | IS ✗ | IS ✗ | IG ✓ | IG ✓ | IS ✗ | IS ✗ | IS ✗ | CONTESTED (rules wrong) |
| CIC-192-168-10-3 | IGNORE | IS ✗ | IG ✓ | IG ✓ | IG ✓ | IG ✓ | IG ✓ | IG ✓ | AGENT-ONLY |
| CIC-192-168-10-5 | ISOLATE_HOST | IS ✓ | IG ✗ | IG ✗ | IG ✗ | IG ✗ | IG ✗ | IG ✗ | RULES-ONLY |
| CIC-192-168-10-8 | ISOLATE_HOST | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | IS ✓ | ALWAYS-CORRECT-BOTH |
| CIC-192-168-10-9 | ISOLATE_HOST | IS ✓ | IG ✗ | IG ✗ | IG ✗ | IS ✓ | IS ✓ | IG ✗ | CONTESTED (rules correct) |
| CIC-23-60-139-27 | IGNORE | BI ✗ | BI ✗ | BI ✗ | BI ✗ | BI ✗ | BI ✗ | BI ✗ | NEVER-CORRECT-EITHER |
| CIC-50-63-243-230 | IGNORE | BI ✗ | BI ✗ | BI ✗ | BI ✗ | BI ✗ | BI ✗ | BI ✗ | NEVER-CORRECT-EITHER |

`*` the r8 column is the r8–r10 trajectory (three decision-identical draws).

Category counts (14 cases):

| Category | Count | Cases |
|---|---|---|
| ALWAYS-CORRECT-BOTH | 5 | 100-149, 100-150, 100-3, 100-6, 10-8 |
| RULES-ONLY | 1 | 10-5 |
| AGENT-ONLY | 1 | 10-3 |
| NEVER-CORRECT-EITHER | 2 | 23-60-139-27, 50-63-243-230 |
| CONTESTED | 5 | 100-147, 100-148, 10-9 (rules correct); 162-208-22-34, 10-255 (rules wrong) |

**Nesting verdict: the two error sets are complementary, not nested.**

- The rules baseline commits errors only on benign cases (all five `IGNORE`
  cases escalated; missed 0/9). The agent also commits errors on malicious
  cases: it returns `IGNORE` on `CIC-192-168-10-5` — a case rules gets right —
  in **all six trajectories**. So agent errors are *not* strictly nested inside
  rules errors.
- Conversely, `CIC-192-168-10-3` is fixed by the agent in **all six**
  trajectories where rules raises a false `ISOLATE_HOST` (AGENT-ONLY).
- Of the five CONTESTED cases, three sit where rules is correct (agent
  instability that a rules-trusting hybrid never sees) and two sit where rules
  is wrong (agent instability that directly decides any hybrid's outcome on
  those cases).

## 3. Zero-tuning hybrid-routing frontier (oracle decomposition)

**Definition used here:** a hybrid that (a) takes the deterministic rules
answer wherever rules is correct and (b) escalates to the LLM agent only where
rules is wrong. On this holdout that escalation set is exactly the five benign
cases (the rules baseline's five false positives); 9/14 cases (64.3%) resolve
inside the rules baseline.

**Method limit, stated plainly again:** this decomposition is scored against
ground-truth labels, so "where rules is correct" is knowledge no runtime router
has. It is an *upper bound* on what routing could buy with these two recorded
decision sets — a cost/coverage envelope, not a deployable hybrid. A
label-free proxy (escalate on rules/agent disagreement) is evaluated as a
sensitivity below and is worse, not better.

### Per-trajectory hybrid outcome (escalation set fixed at the 5 rules-FP cases)

| Trajectory | Hybrid correct | Hybrid FP (of 5) | Hybrid missed (of 9) | Escalated | Escalated-case latency (median) | Tokens per escalated case (mean) |
|---|---|---|---|---|---|---|
| Rules baseline | 9/14 (64.3%) | 5/5 | 0/9 | 0 | ~49–79 ms p50 | 0 |
| r3 | 10/14 (71.4%) | 4/5 | 0/9 | 5/14 (35.7%) | 20.3 s | 21,403 |
| r4 | 11/14 (78.6%) | 3/5 | 0/9 | 5/14 (35.7%) | 22.7 s | 18,321 |
| r5 | 12/14 (85.7%) | 2/5 | 0/9 | 5/14 (35.7%) | 38.1 s | 39,224 |
| r6 | 10/14 (71.4%) | 4/5 | 0/9 | 5/14 (35.7%) | 337.7 s | 27,943 |
| r7 | 10/14 (71.4%) | 4/5 | 0/9 | 5/14 (35.7%) | 194.5 s | 29,080 |
| r8–r10 trajectory | 10/14 (71.4%) | 4/5 | 0/9 | 5/14 (35.7%) | 19.8 s | 21,403 |
| Mean over 6 trajectories | 10.5/14 (75.0%) | 3.5/5 | 0/9 | 5/14 (35.7%) | — | — |

Missed detections stay 0/9 in the hybrid for every trajectory: rules already
acts on every malicious case, and the escalation set contains no malicious
case.

### Latency and cost implications

- 9/14 cases (64.3%) terminate in the deterministic rules path at tens of
  milliseconds (committed rules p50 `48.7`–`78.7 ms`).
- 5/14 cases (35.7%) pay the agent path: median per-case latency among the
  escalated cases ranged from ~`20 s` on the healthy serving nights (r8–r10)
  to `337.7 s` on the degraded night (r6), with a p95 up to ~`1237 s` (r7).
  Mean token spend per escalated case is `18,321`–`39,224` tokens, i.e.
  roughly `91k`–`196k` tokens to resolve the five escalations of one pass.
- All committed draws record `$0.00` (local model, zero prices), so the real
  costs are wall-clock latency and tokens, not dollars. A hybrid inherits the
  serving stack's night-to-night latency variance on exactly the cases it
  escalates.

### Honest read

- The oracle hybrid is **never worse than rules on any recorded trajectory**
  (minimum 10/14, i.e. +1 case) and its false positives are `2`–`4` of 5
  versus rules' 5/5. The run-book anticipated that the honest conclusion might
  be "at best equal to rules"; the recorded data is slightly better than that
  floor — but only via false-positive suppression, and only narrowly:
  - The **stable** gain is exactly one case (`CIC-192-168-10-3`, AGENT-ONLY in
    all six trajectories): 9/14 → 10/14. That is 7.1 percentage points on a
    14-case set — a single case — and the escalation costs a third of the
    dataset's LLM budget to buy it.
  - The larger gains (r4: +2, r5: +3) come from contested benign cases
    (`CIC-162-208-22-34` in r5; `CIC-192-168-10-255` in r4 and r5) that flip
    back to wrong in other trajectories. They are draws, not properties.
- **Label-free sensitivity (why this is not a router):** if the escalation
  trigger is instead "rules and agent disagree" — a runtime-observable signal —
  the escalation set grows to 8/14 cases and now includes
  `CIC-192-168-10-5`, the one RULES-ONLY case, where the agent is consistently
  wrong. Taking the agent's answer there destroys the rules baseline's only
  unique win; the disagreement-triggered hybrid lands at 9/14–11/14 and is
  never better than the oracle hybrid while costing more than twice the
  escalations.
- **Verdict:** on this 14-case set the credible finding is *narrow, positive*:
  complementarity exists (one stable AGENT-ONLY fix, no nested-error
  structure), and an oracle hybrid dominates rules by one to three cases with
  fewer false positives — but the gain is one stable case, it is bought at
  35.7% LLM escalation, and there is no label-free routing rule on record that
  captures it. This document does not claim a deployable hybrid.

## 4. Appendix — decision on the 14 committed `triage.db` files

**Decision: keep the 14 `data/public/cases/*/triage.db` binaries committed.**
They are *not* cleanly rebuildable from committed source artifacts, so nothing
is removed and `.gitignore` is left unchanged. Evidence:

1. **No sources are committed for any case.** Each of the 14 case directories
   (`BOTIOT-192-168-100-147/148/149/150/3/6`, `CIC-162-208-22-34`,
   `CIC-192-168-10-255/3/5/8/9`, `CIC-23-60-139-27`, `CIC-50-63-243-230`)
   contains exactly one file, `triage.db` — no `*.log`, `*.evtx`, flow CSV, or
   any other raw input.
2. **The only rebuild path needs external, uncommitted archives.** Per
   `eval/datasets/README.md`, these databases are built by
   `eval/load_cicids.py` / `eval/load_botiot.py` from the CIC-IDS2017 CSV
   mirror (~810 MB) and the NF-BoT-IoT NetFlow export (~50 MB), both
   downloaded from third-party mirrors. The `.gitignore` records why they are
   not committed: *"the source archives are not redistributable, so the
   databases are committed instead."* Rebuilding therefore requires a network
   download, which the offline-test constraint forbids.
3. **No auto-build code path exists for this root, by design.**
   `eval/run_evals.py::ensure_corpus()` only auto-builds the *synthetic*
   corpus at its own root and explicitly refuses to auto-build into any other
   cases root ("the missing databases are caught by `require_case_databases()`
   instead"); `require_case_databases()` then fails fast rather than scoring
   against a missing database. `eval/corpus_build.py` renders the synthetic
   golden corpus only. So even with the archives present, nothing in the
   committed code rebuilds `data/public/cases/` automatically.
4. **Offline verification would be impossible after removal.** The committed
   holdout recordings (`eval/recordings/public-*-holdout.jsonl`) replay
   against these 14 databases; deleting the binaries would break every replay
   gate and the offline CI job for anyone without the external archives.

Consequently the recorded `git rm --cached` command list is intentionally **not
recommended** and is documented here only for completeness should the source
archives ever be committed with digests:

```bash
# NOT to be run now. Only valid if the external archives (or the case source
# exports) are first committed and a digest-pinned rebuild path exists:
# git rm --cached data/public/cases/*/triage.db
# and replace the case-directory allow-list in .gitignore with a plain
# data/public/cases/*/triage.db ignore.
```

The `corroboration-manifest.json` was left untouched: every claim it pins maps
a README headline figure to an already-committed artifact, and this document
adds derived analysis, not a new headline claim.
