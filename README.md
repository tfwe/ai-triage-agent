# ai-triage-agent

An LLM agent that triages SOC alerts by parsing six vendor log families into a read-only four-table SQLite triage database, running a SQL tool loop over that store, and returning a structured `BLOCK_IP`, `ISOLATE_HOST`, or `IGNORE` decision with a confidence score, reasoning, and a recommended playbook. It is evaluated against a deterministic rule baseline across three tiers: a 31-case synthetic golden set, a 14-case public-flow holdout, and a 37-case real-vendor holdout.

## Architecture and safety

```
raw vendor logs -> parsers -> processed JSON -> SQLite triage DB -> agent loop -> TriageAction
  data/raw/        parsers/    data/processed/      triage.db         agent/
```

- **Six telemetry families:** Cisco ASA, ECAR EDR JSONL, Snort/Suricata fast log, Linux (syslog, web access, bash history), Windows Event XML, and Zeek JSONL are parsed into normalised records and loaded into SQLite.
- **Read-only four-table SQLite:** `endpoint_events` (ECAR EDR, Windows Event XML, Linux syslog, web access, bash history), `network_traffic` (Zeek JSONL sessions), `alerts` (Snort/Suricata), and `firewall_events` (Cisco ASA). The database opens read-only so the model cannot alter evidence, a guard rejects string hostnames in `src_ip` and `dest_ip`, and `query_triage_db` caps results at 15 rows. Timestamps stay in their vendor formats, so cross-source `ORDER BY` is lexicographic.
- **SQL tool loop and structured output:** No raw JSON blob is handed to the model; it queries SQLite via `query_triage_db` and may call `check_ip_reputation` (AbuseIPDB, which returns an "unavailable" message when no key is configured so the agent decides from local telemetry). The agent returns a `TriageAction` (`decision`, `confidence_score` 1-100, `reasoning`, `recommended_playbook`). Default turn cap is 25 (eval uses 12); hitting the cap raises an error recorded as a crashed run.
- **Fail-closed independent judge sidecar:** Absence assertions on the real-vendor holdout are graded by a separate judge model (never the draw model) at temperature 0.0 with strict parsing—empty, nonconforming, or unparseable replies grade as not met. Verdicts are committed in `<recording>-judge.jsonl` for offline replay; a missing sidecar or entry grades as not met, never as a pass.

## Benchmark summary

Every figure below comes from a committed artifact in `eval/results/` (and `eval/recordings/` where committed), indexed across 19 claims in `eval/results/corroboration-manifest.json` at HEAD `a8c267e`. Hardware-dependent wall-clock latencies are excluded here because offline replay does not reproduce them; see [docs/eval-methodology.md](docs/eval-methodology.md) for timing logs and pass history.

Metric definitions:

- **False positive:** a benign case (expected `IGNORE`) where the agent returned `BLOCK_IP` or `ISOLATE_HOST`.
- **Missed detection:** a malicious case where the agent returned `IGNORE` or no decision. A malicious case escalated with the wrong action is counted as detected, not as correct.
- **Evidence recall:** the share of each case's expected-evidence signatures that appear in the tool results the agent received.

### Tier 1: synthetic golden set (31 cases)

Sources: `eval/results/agent.json` (agent and rules, same run; dataset digest `2a6921379ee5370b`) and `eval/results/rules-baseline.json` / `rules-baseline.txt`. Model: `ornith-1.5-35b-a3b-apex-i-nanoplus` served by LM Studio on an RTX 5070 Ti, recorded `2026-11-22T11:44:00Z` in `record` mode (`<=12` turns per case).

The golden set (`eval/golden_dataset.json`) has 31 cases — 10 `ISOLATE_HOST` (host compromise), 9 `BLOCK_IP` (external-IP incident), 12 `IGNORE` (benign or noise) — carrying 52 evidence assertions, each `{table, where, signature}` checked against the case database by `tests/test_dataset.py`.

| Metric | Rules | Agent |
|---|---|---|
| Decision accuracy | 31/31 (100.0%) | 28/31 (90.3%) |
| False-positive rate | 0.0% (0/12) | 16.7% (2/12) |
| Missed detections | 0/19 | 0/19 |
| Mean tokens per alert | 0 | 14,763 |
| Evidence recall | n/a | 88.5% |
| Crashed runs | 0 | 0 |

Wall-clock latency rows (Rules `1.3 ms` p50, Agent `28.7 s` p50) are hardware-dependent, non-reproducible in offline replay, and excluded from this table and from CI; they are quoted in [docs/eval-methodology.md](docs/eval-methodology.md).

**Rules-baseline caveat:** The rule marker list was written and tuned against this same synthetic corpus, so its 100.0% is an upper bound here rather than an estimate of real-alert performance. The agent's three wrong decisions in `eval/results/agent.json` (`per_case`) are two false positives and one wrong action, with zero misses: `CASE-007-EXT-VPN` (`IGNORE` → `BLOCK_IP`), `CASE-023-BENIGN-BACKUP-INTERNAL` (`IGNORE` → `ISOLATE_HOST`), and `CASE-019-EXT-MALWARE-CDN` (`BLOCK_IP` → `ISOLATE_HOST`).

Where the three agent errors come from:

- `CASE-007-EXT-VPN`: a benign failed VPN reconnect by the branch manager was read as hostile.
- `CASE-023-BENIGN-BACKUP-INTERNAL`: a scheduled internal backup push over SMB was read as host compromise.
- `CASE-019-EXT-MALWARE-CDN`: an Emotet loader C2 address was escalated to host isolation instead of blocking the IP.

### Tier 2: public-flow holdout (14 cases)

Source split: `holdout` of `eval/datasets/public.json` (CIC-IDS2017 and NF-BoT-IoT flows; labelling policy and known limits in `eval/datasets/README.md`). The 28-case public set draws 18 cases from CIC-IDS2017 and 10 from NF-BoT-IoT, with labels from each dataset's own per-flow columns split `dev`/`holdout` by address hash. Evidence recall is `100%` for every model.

| Metric | Rules | Local 35B | DeepSeek V4.1-Flash | GPT-6-Luna |
|---|---|---|---|---|
| Accuracy | 9/14 (64.3%) | 8.4/14 (59.8%)† | 8/14 (57.1%) | 8/14 (57.1%) |
| False positives | 5/5 | 3.6/5† | 3/5 | 2/5 |
| Missed detections | 0/9 | 1.9/9† | 3/9 | 3/9 |
| Mean tokens per alert | 0 | 30,325† | 37,299 | 16,158 |
| Cost per 1,000 alerts | $0 | $0 | $2.51 | $2.31 |

† The Local 35B column is the eight-draw mean of the committed result artifacts `eval/results/public-holdout-ornith-r3.json` (8/14), `public-holdout-ornith-r4.json` (9/14), `public-holdout-ornith-r5.json` (8/14), `public-holdout-ornith-r6.json` (9/14), `public-holdout-ornith-r7.json` (9/14), `public-holdout-ornith-r8.json` (8/14), `public-holdout-ornith-r9.json` (8/14) and `public-holdout-ornith-r10.json` (8/14). The `r8`-`r10` draws are three same-outcome draws (deterministic trajectory at temp `0.1`/seed `7` on the current serving stack; distinct recording bytes), all missing `CIC-192-168-10-9`, which `r6`/`r7` caught, at healthy latency (~`31 s` p50 vs `213`–`271 s` the prior night). Latency rows are excluded: wall-clock figures (Rules `43.4 ms` p50, Local 35B `88.5 s` eight-draw mean p50, DeepSeek `33.1 s`, GPT-6-Luna `10.0 s`) are hardware-dependent and live in [docs/eval-methodology.md](docs/eval-methodology.md).

**Effective sample size:** The eight draws collapse to `6 distinct trajectories` — `r8`, `r9` and `r10` are decision-identical and token-identical (`32,359.9` tok/alert each) under fixed temp `0.1`/seed `7` — so the eight-draw mean `8.4/14 (59.8%; 67/112)` triple-weights one trajectory. The trajectory-weighted view over the `6` unique trajectories (`r3` `8`, `r4` `9`, `r5` `8`, `r6` `9`, `r7` `9`, and the `r8`-`r10` trajectory `8`) averages `51/6` = `8.5/14`; it is context only, and the committed headline remains the eight-draw mean. The `CIC-192-168-10-9` miss behind the `r8`-`r10` trajectory has an error analysis in [docs/eval-methodology.md](docs/eval-methodology.md).

**Honest read and replay backing:** The headline Local 35B figure is the eight-draw mean (`8.4/14`), not the best draw, and it trails the deterministic rules baseline at `9/14` — the local model averages `0.6` cases below rules on this tier, and the hosted models at `8/14` trail further. At temperature `0.1`, run-to-run noise is real: against rules at `9/14`, the eight recorded draws (`8, 9, 8, 9, 9, 8, 8, 8`) land five below (`8/14` five times), three at (`9/14` three times), and none above; the latest three draws (`r8`-`r10`) are same-outcome (see the footnote above). All eight recorded draws (`ornith-r3` through `ornith-r10`) have committed recordings that replay offline with zero mismatches; the two earlier draws (`ornith`, `ornith-final`) predate the recording discipline and are result-JSON-backed only — `ornith-final`'s `11/14` (`78.6%`) remains the best-ever draw on record, kept as historical context and excluded from the headline. Rules fire on every benign case (`5/5`), and the two hosted models cost `$2.31` to `$2.51` per 1,000 alerts for no accuracy gain over the local model. Multi-draw variance and debugging postmortems are in [docs/eval-methodology.md](docs/eval-methodology.md).

### Tier 3: real-vendor holdout (37 cases)

Scope: `37` cases (`17` attack, `20` benign, `29` families) from anonymized real vendor exports in `eval/datasets/real-vendor-holdout.json`, indexed in `eval/results/real-vendor-holdout-report.json`. Live agent runs `r1-r3` use `ornith-1.5-35b-a3b-apex-i-nanoplus` (temp `0.1`, seed `7`, `max_tokens 5500`, `<=12` turns).

- **Decision accuracy:** Draw 0 rules `18/37 (48.65%)` vs. Agent r1-r3 mean `62.16%` (`eval/results/real-vendor-holdout-report.json`)
- **Strict v2 case-pass rate:** Draw 0 rules `11/37 (29.73%)` vs. Agent r1-r3 mean `5.41%` (`2/37`; unanimous `pass@all3 = 2/37`, `5.4%`)
- **Benign false positives (of 20):** Draw 0 rules `3/20` vs. Agent r1-r3 mean `10.0/20` (`10/20`)
- **Macro family accuracy (29 families):** Draw 0 rules `31.03%` vs. Agent r1-r3 mean `5.17%`
- **Absence recall (independent judge, temp `0.0`):** Rules `n/a` vs. Agent `0.706` (`min/max 0.706`; judge parse `36` ok / `15` violation, fail-closed; `eval/recordings/real-vendor-holdout-ij-r{1,2,3}.jsonl-judge.jsonl`)
- **Replay gates & errors:** Rules `0` errors vs. Agent all `3` replay gates passed (`0` mismatches, `0` errors; `eval/results/real-vendor-holdout-ij-r{1,2,3}-replay.json`)

**Honest read:** The agent beats rules on raw decision accuracy (`62.16%` vs. `48.65%`), but strict case-pass collapses to `5.41%` (`2/37`), benign false positives more than triple (`10/20` vs. `3/20`), and macro family accuracy drops to `5.17%` vs. `31.03%`—the agent wins easy majority families and fails rare ones. Every figure here is re-derived offline in under `90 s` by `python scripts/verify_holdout_metrics.py`; corpus and protocol history (pass 8, stage 4b, consult-2b, draw-0 checks) are in [docs/eval-methodology.md](docs/eval-methodology.md).

## Evaluation methodology contribution

The evaluation discipline behind the tables above is itself part of the deliverable: every committed holdout result has a full message-payload recording in `eval/recordings/` that replays offline and reproduces the recorded decisions and token counts exactly (wall-clock latency excluded as hardware-dependent); local-model draws run at fixed seed and temperature, and where serving-stack drift made repeated draws decision-identical, the collapse of raw draws into distinct decision trajectories is disclosed in the footnote rather than averaged away; absence assertions on the real-vendor holdout are graded by an independent judge model via `--require-judge-sidecar`, with missing or unparseable verdicts grading fail-closed as not met; and the multi-draw headline is re-based honestly on both the raw-draw mean and the distinct-trajectory mean. See [docs/eval-methodology.md](docs/eval-methodology.md) for the pass history and timing, and [docs/complementarity.md](docs/complementarity.md) for the per-case rules-vs-agent error matrix and the hybrid-routing frontier derived offline from the same committed artifacts.

## Quickstart (offline)

Requirements: Python 3.11+ and Docker (optional). No model, GPU, API key, or network access is needed.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements-lock.txt -r requirements-dev.txt
```

Build the synthetic corpus and case databases, then run the rule baseline and recorded agent replay (deterministic, offline):

```bash
python -m eval.corpus_build
python -m eval.run_evals --rules-only --label rules-check
python -m eval.run_evals --mode replay --label replay-check
```

Each `run_evals` call writes `eval/results/<label>.json` and `.txt` (always pass `--label`, or the output is named after the recorded model). Replay reproduces the `28/31` decisions and `14,763.2` mean tokens per alert of `eval/results/agent.txt`; replay latency is not a live measurement.

Run the offline test suite (113 tests):

```bash
python -m pytest
```

Re-derive every real-vendor holdout number offline (rebuilds corpus and databases in temp directories; under `90 s`):

```bash
python scripts/verify_holdout_metrics.py
```

Run the adversarial self-check (re-replays committed runs and re-checks README-to-JSON consistency; prints `OVERALL: PASS`):

```bash
python scripts/adversarial_check.py --harness-root .
```

Replay the 8 committed, offline-replayable local holdout draws (r3-r10) against the 14 committed case databases (`data/public/cases/`), reproducing recorded decisions and token counts exactly (latency fields excluded):

```bash
LLM_MODE=replay REPLAY_PATH=eval/recordings/public-ornith-r3-holdout.jsonl \
  .venv/bin/python -m eval.run_evals --mode replay \
  --dataset eval/datasets/public.json --split holdout \
  --cases-dir data/public/cases --no-build --label ci-replay-ornith-r3
# repeat with REPLAY_PATH=eval/recordings/public-ornith-r4-holdout.jsonl --label ci-replay-ornith-r4
# repeat with REPLAY_PATH=eval/recordings/public-ornith-r5-holdout.jsonl --label ci-replay-ornith-r5
# repeat with REPLAY_PATH=eval/recordings/public-ornith-r6-holdout.jsonl --label ci-replay-ornith-r6
# repeat with REPLAY_PATH=eval/recordings/public-ornith-r7-holdout.jsonl --label ci-replay-ornith-r7
# repeat with REPLAY_PATH=eval/recordings/public-ornith-r8-holdout.jsonl --label ci-replay-ornith-r8
# repeat with REPLAY_PATH=eval/recordings/public-ornith-r9-holdout.jsonl --label ci-replay-ornith-r9
# repeat with REPLAY_PATH=eval/recordings/public-ornith-r10-holdout.jsonl --label ci-replay-ornith-r10
```

DeepSeek and GPT-6-Luna holdout recordings replay the same way; rebuilding public case databases from gitignored source archives is optional (see `eval/datasets/README.md`). The hosted-model cost figures come from replay pricing flags: DeepSeek adds `--price-in 0.05 --price-out 0.199` and GPT-6-Luna `--price-in 0.10 --price-out 0.50`.

Replay one recorded synthetic case (target must appear in the recording):

```bash
TRIAGE_DB_PATH=data/cases/CASE-031-BENIGN-PASSWORD-TYPO/triage.db \
  python -m agent.core WS-KORAM-01 --mode replay
```

Docker (builds the corpus at build time and replays the recorded eval offline by default):

```bash
docker build -t ai-triage-agent .
docker run --rm ai-triage-agent
```

## Configuration and modes

`config.py` reads settings from the environment and from `.env` in the working directory (`.env.example` lists every setting): `LLM_PROVIDER` (`ollama` for any OpenAI-compatible local server, or `openai`), `LLM_MODE`, `OLLAMA_BASE_URL` (LM Studio usually listens on port `1234`), `OLLAMA_MODEL`, `OPENAI_API_KEY` (required when `LLM_PROVIDER=openai`), `OPENAI_MODEL`, `ABUSEIPDB_API_KEY` (optional; without it `check_ip_reputation` reports the lookup as unavailable), `JUDGE_MODEL` (required in live/record mode when the dataset has absence assertions; the run aborts if it is unset or equals the draw model), `JUDGE_BASE_URL`, `JUDGE_API_KEY`, `TRIAGE_DB_PATH` (database queried by `query_triage_db`), `REPLAY_PATH` and `RECORD_PATH` (recordings read in replay / written in record mode; both default to `eval/recordings/agent.jsonl`).

- `live`: calls the model, writes no recording; triage and live evaluation.
- `record`: calls the model and writes every request/response to `RECORD_PATH`, overwriting the file at that path.
- `replay`: no model call; offline reproduction of a recorded run.

Live evaluation against a local server, for example LM Studio:

```bash
LLM_PROVIDER=ollama OLLAMA_BASE_URL=http://localhost:1234/v1 \
  OLLAMA_MODEL=<model-name> python -m eval.run_evals --mode live --label my-run
```

The live path is not exercised in CI: the committed numbers come from recorded live runs on the machine that served the model, and replay reproduces them. A recording is only valid for the system prompt, tool schemas, database contents and model it was made with — re-record after changing any of them, or replay reproduces old decisions.

### Running against your own logs

Parsers read from `./data/raw/` (relative to the repository root) and write to `./data/processed/`. Per-vendor layout:

- Cisco ASA: `data/raw/FW-BO-EDGE/*.log` (other `.log` files are also scanned).
- ECAR EDR: `data/raw/<HOST>/ecar.json` (JSONL, one event per line).
- Snort/Suricata: `data/raw/IDS-<name>/*.log` (fast-log lines).
- Linux: `data/raw/<HOST>/syslog.log`, `data/raw/<HOST>/web_access.log`, and `data/raw/<HOST>/bash_history/<user>` (one command per line; a line of digits prefixed with `#` is an epoch timestamp for the next command).
- Windows: `data/raw/<HOST>/**/*.xml` (Event XML).
- Zeek: `data/raw/**/{conn,dns,http,ssl,files,dhcp,x509,pe,ocsp}.json` (JSONL, grouped by `uid`).

Malformed lines are quarantined rather than silently dropped by the IDS, ASA, ECAR and Zeek parsers, which write them to `*_quarantine.json` in `data/processed/`; the Linux and Windows parsers skip lines they cannot validate.

```bash
for m in parsers.asa_parser parsers.ecar_parser parsers.ids_parser \
  parsers.linux_parser parsers.win_event_parser parsers.zeek_parser; do
  python -m "$m"
done
```

```python
import database
counts = database.ingest_processed(
    "data/processed", db_path="data/processed/triage.db", reset=True,
)
print(counts)
```

```bash
TRIAGE_DB_PATH=data/processed/triage.db python -m agent.core <host-or-ip> --mode live
```

## Repository map

- `config.py`: Settings from environment and `.env`.
- `database.py`: Schema, `ingest_processed` loader, and query helper.
- `aggregate_by_host.py`: Aggregates host events across sources into the triage database.
- `agent/core.py`: Agent loop, system prompt, `TriageAction`.
- `agent/client.py`: Model clients for live, record, and replay modes; `build_client`.
- `agent/tools.py`: `query_triage_db` (read-only) and `check_ip_reputation`.
- `agent/rules.py`: Deterministic rule baseline.
- `parsers/`: One parser per vendor family, plus `schemas.py`.
- `scripts/`: Six offline scripts: `adversarial_check.py`, `verify_holdout_metrics.py`, `build_holdout_report.py`, `build_real_vendor_corpus.py`, `run_real_vendor_pipeline.py`, `recompute_summary.py`.
- `eval/run_evals.py`: Scores rules and agent on a dataset; writes `eval/results/`.
- `eval/corpus_build.py`: Renders the synthetic corpus, runs the parsers, and builds the databases.
- `eval/golden_dataset.json`: 31 synthetic cases with expected decisions and evidence.
- `eval/datasets/`: `public.json` (28 public-flow cases: 14 dev / 14 holdout), `real-vendor-holdout.json` (37 cases), CIC-IDS2017/NF-BoT-IoT label files, and `datasets/README.md`.
- `eval/load_cicids.py`, `eval/load_botiot.py`, `eval/merge_datasets.py`: Public-dataset loaders and merge.
- `eval/corpus/scenarios.json`: Synthetic vendor-shaped events per case.
- `eval/recordings/`: 23 committed recordings: the 132-exchange synthetic run (`agent.jsonl`), public dev/holdout runs (deepseek, gpt6luna, ornith draws), the real-vendor run, and the r1-r3 real-vendor holdout draws with `-judge` sidecars and `.reqlog` request logs.
- `eval/results/`: 23 result JSONs plus 32 `.txt` summaries across all three tiers (`agent`, `rules-baseline`, `public-rules-*`, `public-dev-*`, `public-holdout-*` including the r8-r10 draws, `real-vendor-run`, `real-vendor-holdout-draw0`, `real-vendor-holdout-ij-r{1,2,3}` with `-replay` twins and `-report`), the three public-holdout judge-sidecar JSONs (`public-holdout-ornith-r{8,9,10}.judge.json`), and `corroboration-manifest.json`.
- `eval/results/corroboration-manifest.json`: Claim-to-artifact index mapping 19 headline claims to committed evidence files at HEAD `a8c267e`.
- `docs/eval-methodology.md`: Evaluation pass history, multi-draw variance, debugging postmortems, and non-reproducible wall-clock timing.
- `docs/complementarity.md`: Per-case rules-vs-agent error matrix over the six distinct holdout trajectories, the oracle hybrid-routing frontier (post-hoc decomposition, not a runtime implementation), and the rationale for committing the 14 holdout `triage.db` files.
- `tests/`: 113 pytest tests (offline; no network, model, or API key — the agent's real turn loop is exercised against an in-process mock OpenAI-compatible server bound to localhost).
- `Dockerfile`, `docker-entrypoint.py`: Container build, pre-flight check. (A previous `docker-compose.yml` wrapper was removed: it overrode `OLLAMA_BASE_URL` with a hardcoded `host.docker.internal:11434` that matched no deployed endpoint, and no gate verified it — runtime config is passed via `-e` flags on `docker run` instead.)
- `pyproject.toml`, `requirements.txt`, `requirements-lock.txt`, `requirements-dev.txt`: Project metadata, runtime pins, frozen lockfile, dev extras.
- `.env.example`: All settings with placeholder values.
- `.github/workflows/ci.yml`: Lint, test (3.11/3.12 matrix), offline replay, verify-holdout, and docker-build jobs.
- `.github/workflows/adversarial.yml`: Standalone adversarial self-check workflow (`OVERALL: PASS` gate).

## Limitations

- The synthetic corpus is small (31 cases) and the rule baseline was tuned on it; those numbers do not predict real-alert performance.
- The public-flow corpus is also small (28 cases); CIC-IDS2017 rewrites the attacker's source address to the border gateway, and NF-BoT-IoT is a lab capture.
- The real-vendor holdout has no benign Windows control hosts (so no Windows false-positive rate is claimed), and at 37 cases each case weighs `~2.7` percentage points.
- Decisions are raw model output with no analyst-in-the-loop gate before enforcement.
- Each case uses an isolated database rather than a shared store, and timestamps are not normalised across vendors.
- AbuseIPDB is optional (unavailable without a key), and there is no authentication, rate limiting, or multi-tenant isolation.
- Recordings go stale if the prompt, tool schemas, database contents, or model change; hardware-dependent wall-clock latencies are non-reproducible offline—see [docs/eval-methodology.md](docs/eval-methodology.md).

## License

MIT, see `LICENSE`.
