# ai-triage-agent

An agent that triages SOC alerts automatically: it parses logs from six vendors into a read-only SQLite database, investigates each alert by querying that store over several turns, and returns a structured `BLOCK_IP`, `ISOLATE_HOST`, or `IGNORE` decision. It exists because raw vendor logs cannot fit in a model's context, and because small benchmark sets flatter LLM agents: the paired harness keeps every committed number replayable offline and keeps the failures visible.

## How It Works

1. **Log parsing (6 formats).** `parsers/` turn raw logs into normalised JSON: Cisco ASA, ECAR EDR JSONL, Snort/Suricata fast logs, Linux (syslog, web access, bash history), Windows Event XML, and Zeek JSONL. The ASA, ECAR, IDS, and Zeek parsers quarantine malformed lines; the Linux and Windows parsers skip lines they cannot validate.
2. **Read-only SQLite guardrails.** Each case's evidence loads into a four-table database: `endpoint_events`, `network_traffic`, `alerts`, and `firewall_events`. The agent's only data tool, `query_triage_db`, opens that file with SQLite URI `mode=ro`, so the model cannot modify or delete evidence. The tool also rejects string hostnames in the `src_ip`/`dest_ip` columns (a schema error the model can self-correct) and caps results at 15 rows to protect the context window.
3. **Multi-turn tool loop.** `agent/` runs the model against that store. The model never sees a raw log blob; it only sees the query tool's results. It can call `query_triage_db` and `check_ip_reputation` (AbuseIPDB; without a key the lookup reports itself unavailable, so the agent decides from local telemetry alone). The loop is capped at 25 turns live and 12 turns in evaluation. A run that exhausts the cap without a decision is recorded as a crashed run.
4. **Structured output, record and replay.** The loop ends in a `TriageAction`: `decision` (`BLOCK_IP`, `ISOLATE_HOST`, or `IGNORE`), `confidence_score` (1-100), `reasoning`, and `recommended_playbook`. Record mode writes every model exchange to a JSONL recording under `eval/recordings/`. Replay mode re-runs a recording with no model, GPU, or network, and reproduces the recorded decisions and token counts exactly. Wall-clock latency is the one field replay cannot reproduce, so it is excluded from results and CI.

## Benchmark Results and Failure Analysis

Three tiers: a 31-case synthetic golden set, a 14-case public-flow holdout (CIC-IDS2017 and NF-BoT-IoT), and a 37-case real-vendor holdout built from anonymized vendor exports. Every cell below is recomputed from committed result JSONs by `scripts/adversarial_check.py`. The pattern across tiers is the point: performance falls as the logs get messier, and the harness shows where.

| Tier | Metric | Rules | Local 35B | DeepSeek V4.1-Flash | GPT-6-Luna |
|---|---|---|---|---|---|
| Synthetic (31 cases) | Accuracy | 31/31 (100.0%) | 28/31 (90.3%) | not run | not run |
| Synthetic (31 cases) | False positives | 0/12 | 2/12 | not run | not run |
| Synthetic (31 cases) | Missed detections | 0/19 | 0/19 | not run | not run |
| Synthetic (31 cases) | Mean tokens per alert | 0 | 14,763 | not run | not run |
| Synthetic (31 cases) | Evidence recall | n/a | 88.5% | not run | not run |
| Public flows (14 cases) | Accuracy | 9/14 (64.3%) | 8.4/14 (59.8%)† | 8/14 (57.1%) | 8/14 (57.1%) |
| Public flows (14 cases) | False positives | 5/5 | 3.6/5† | 3/5 | 2/5 |
| Public flows (14 cases) | Missed detections | 0/9 | 1.9/9† | 3/9 | 3/9 |
| Public flows (14 cases) | Mean tokens per alert | 0 | 30,325† | 37,299 | 16,158 |
| Public flows (14 cases) | Cost per 1,000 alerts | $0 | $0 | $2.51 | $2.31 |
| Real vendor (37 cases) | Decision accuracy | 21/37 (56.76%) | 23/37 (62.16%) | not run | not run |
| Real vendor (37 cases) | Strict case pass | 11/37 (29.73%) | 2/37 (5.41%) | not run | not run |
| Real vendor (37 cases) | Benign false positives | 0/20 | 10.0/20 | not run | not run |

† The Local 35B public cells are the eight-draw mean over the committed results `eval/results/public-holdout-ornith-r3.json` through `-r10.json` (8, 9, 8, 9, 9, 8, 8, 8 of 14). Disclosed effective sample size: the eight draws collapse to 6 distinct trajectories, because r8, r9, and r10 are decision-identical at temp 0.1/seed 7. That triple-weights one trajectory; weighted over the 6 unique trajectories the mean is 8.5/14. All eight draws have committed recordings that replay offline with zero mismatches.

**Synthetic tier.** The rule marker list was written and tuned on this same corpus, so the rules 31/31 is a tuned ceiling, not a performance estimate. The agent's three errors: two false positives (a benign VPN reconnect read as hostile, a scheduled internal backup read as host compromise) and one wrong action on a real C2 address (isolating the host instead of blocking the IP). Per-case detail is in [docs/eval-methodology.md](docs/eval-methodology.md).

**Public tier.** The local model's headline trails the deterministic baseline: 8.4/14 against rules at 9/14, where rules fire on every benign case (5/5 false positives) and miss none. The hosted models land at 8/14 for $2.31-$2.51 per 1,000 alerts, with no accuracy gain over the local model. `ornith-final`'s 11/14 (78.6%) remains the best-ever draw on record; it predates the recording discipline, is kept as historical context only, and is excluded from the headline. The one recurring miss, `CIC-192-168-10-9`, has an error analysis in [docs/eval-methodology.md](docs/eval-methodology.md), and [docs/complementarity.md](docs/complementarity.md) maps which cases each approach gets right.

**Real vendor tier.** The harsh numbers are the point of the harness. The agent beats rules on raw decision accuracy (62.16% vs 56.76%), but strict case pass collapses to 5.41% (2/37) against rules' 29.73% (11/37), and benign false positives run 10/20 where rules, after the `classify_ip` victim-of-inbound fix, fire on none (0/20); macro family accuracy across 29 families falls from 31.03% to 5.17%: the agent wins easy majority families and fails rare ones. The rules fix removes the baseline's self-inflicted noise — an internal target described as under attack is a victim, not the actor — which makes the agent's 10/20 benign false positives the tier's cleanest signal. A better-looking raw score on messy vendor exports hides worse triage, and this harness surfaces that instead of a 99% figure on toy data. The corpus has no benign Windows control hosts, so no Windows false-positive rate is claimed. Absence assertions are graded by an independent judge at temperature 0 (protocol split below).

**Protocol split by tier.** The public tier (`eval/datasets/public.json`, v1 schema, dataset hash `1a55263e23499af0`) is decision-graded only: 0 of its 28 cases carry assertions, so the absence judge has nothing to grade, and `judge_configured=false` there is by design, not an omission. The real-vendor tier (`eval/datasets/real-vendor-holdout.json`, v2) is decision plus absence-judged under `--require-judge-sidecar`, exercised end-to-end by the independent temp-0 27B judge on draws `ij-r1` through `ij-r3`. The fail-closed refusal is a feature: invoking `--require-judge-sidecar` where no judged run exists exits non-zero (absence ungraded, `absence_ok=None`) instead of silently passing unjudged cases. Verdicts are committed in `<recording>-judge.jsonl` sidecars and replay offline.

## Offline Quickstart

No GPU, API key, or network access is needed for any command below.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-lock.txt -r requirements-dev.txt
```

Run the tests, replay one recorded holdout draw deterministically, then run the self-check:

```bash
env -u PYTHONPATH .venv/bin/python -m pytest -q

LLM_MODE=replay REPLAY_PATH=eval/recordings/public-ornith-r8-holdout.jsonl \
  env -u PYTHONPATH .venv/bin/python -m eval.run_evals --mode replay \
  --dataset eval/datasets/public.json --split holdout \
  --cases-dir data/public/cases --no-build --label public-holdout-ornith-r8-replay

env -u PYTHONPATH .venv/bin/python scripts/adversarial_check.py --harness-root .
```

The replay command reads the committed recording only; it needs no `.env` keys. `run_evals` writes `eval/results/<label>.json` and `.txt` (always pass `--label`, or the output is named after the recorded model). `adversarial_check.py` prints `OVERALL: PASS` after re-running replay copies and recomputing every README cell against the committed JSONs. The full command set, including the remaining recordings, price flags, and Docker, is in [docs/eval-methodology.md](docs/eval-methodology.md).

## Project Layout

- `parsers/`: one parser per vendor format, plus `schemas.py`. Raw logs are read from `data/raw/`, processed JSON is written to `data/processed/`; per-vendor paths are in [docs/eval-methodology.md](docs/eval-methodology.md).
- `agent/`: the tool loop and `TriageAction` (`core.py`), model clients for live/record/replay (`client.py`), tools (`tools.py`), and the deterministic baseline (`rules.py`).
- `eval/`: `run_evals.py` (scores rules and agent), `corpus_build.py` (renders the synthetic corpus), plus datasets, recordings, and results.
- `scripts/`: `adversarial_check.py` (six-section offline self-check), `verify_holdout_metrics.py`, and the corpus/pipeline builders.
- `tests/`: 116 offline tests; the agent's real turn loop runs against an in-process mock OpenAI-compatible server on localhost.
- Full evaluation detail, draw-by-draw breakdowns, the judge rubric, the corroboration manifest, and the configuration reference: [docs/eval-methodology.md](docs/eval-methodology.md).
- Per-case rules-vs-agent error matrix and the hybrid-routing frontier over the six distinct holdout trajectories: [docs/complementarity.md](docs/complementarity.md).

## License

MIT, see `LICENSE`.
