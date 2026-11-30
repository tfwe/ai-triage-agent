# ai-triage-agent

A Python agent that triages SOC alerts. It parses vendor logs into a SQLite triage database, lets an LLM query that database through tools, and returns a structured decision (`BLOCK_IP`, `ISOLATE_HOST` or `IGNORE`) with a confidence score, reasoning and a recommended playbook. It is evaluated on a 31-case synthetic golden set against a deterministic rule baseline.

## What it does

- Parses six telemetry families into normalised records: Cisco ASA, ECAR EDR JSONL, Snort/Suricata fast log, Linux (syslog, web access, bash history), Windows Event XML and Zeek JSONL.
- Loads the parser output into a SQLite triage database with four tables.
- Runs an agent loop in which the model queries SQLite itself with a `query_triage_db` tool. No JSON blob is handed to the model. The database is opened read-only.
- Optionally calls `check_ip_reputation` (AbuseIPDB). With no key configured, the tool returns an "unavailable" message and the agent decides from local telemetry.
- Returns a `TriageAction`: `decision`, `confidence_score` (1-100), `reasoning`, `recommended_playbook`.

## Example output

One case from the committed public-dataset holdout run
(`eval/results/public-holdout-ornith-r3.json` and
`eval/results/public-holdout-ornith-r3.txt`: local model
`ornith-1.5-35b-a3b-apex-i-nanoplus`, cases=14 split=holdout, recorded
2026-11-26). Excerpted verbatim from those two files (one case shown).

Run header, plus the per-case line the eval prints for
`BOTIOT-192-168-100-147`, a NetFlow case whose expected decision is
`ISOLATE_HOST` (the latency shown is the wall-clock measurement of the
original run, which replay does not reproduce):

```
mode=record model=ornith-1.5-35b-a3b-apex-i-nanoplus cases=14 split=holdout dataset=1a55263e23499af0 at 2026-11-26T09:06:11Z
  [ok ] BOTIOT-192-168-100-147           expected=ISOLATE_HOST agent=ISOLATE_HOST (501.2s, 7 tools, 16503 tok)
```

The decision the agent returned for that case, as stored in the result JSON:
`ISOLATE_HOST` with confidence 72, a recommended playbook, and 1 of 1
expected evidence signatures surfaced in its tool results:

This block is the eval harness's per-case record (confidence, playbook and evidence counts), not the agent's `TriageAction` fields named in the earlier bullet list; the agent's reasoning text and full tool trace are in the committed recording `eval/recordings/public-ornith-r3-holdout.jsonl`.

```json
{
  "id": "BOTIOT-192-168-100-147",
  "expected": "ISOLATE_HOST",
  "decision": "ISOLATE_HOST",
  "confidence": 72,
  "playbook": "Isolate 192.168.100.147 from the network. Preserve forensic images, review running processes and scheduled tasks, hunt for lateral-movement tooling and credential dumps, rotate all credentials associated with the host, and correlate with the destination host 192.168.100.3 to determine whether the HTTP service was successfully abused.",
  "latency_ms": 501151.18750883266,
  "tokens": 16503,
  "cost_usd": 0.0,
  "prompt_tokens": 10590,
  "completion_tokens": 5913,
  "tool_calls": 7,
  "turns": 3,
  "evidence_found": 1,
  "evidence_total": 1,
  "error": null
}
```

At the end of the run the eval prints the summary table
(`eval/results/public-holdout-ornith-r3.txt`, verbatim):

```
mode=record model=ornith-1.5-35b-a3b-apex-i-nanoplus cases=14 split=holdout dataset=1a55263e23499af0 at 2026-11-26T09:06:11Z

  metric                             rules           agent
  ------------------------------------------------------
  Decision accuracy                   9/14            8/14
  Accuracy                           64.3%           57.1%
  False-positive rate               100.0%           80.0%
  False positives                      5/5             4/5
  Missed detections                    0/9             2/9
  Latency p50                      72.3 ms      34538.2 ms
  Latency p95                     725.9 ms     498943.0 ms
  Mean tokens / alert                  n/a         27529.8
  Evidence recall                      n/a          100.0%
  Crashed runs                           0               0
  Cost (run)                       $0.0000         $0.0000
  Cost / 1,000 alerts                $0.00           $0.00
```

Replaying the committed recording
(`eval/recordings/public-ornith-r3-holdout.jsonl`, command in
"Reproducing the numbers offline" below) reproduces the decisions and token
counts of this run exactly, with no model, GPU or network access.

## Measured results

Source: `eval/results/agent.txt` (agent and rules, same run) and `eval/results/rules-baseline.txt` (rules only). Both score the same 31 cases against the same case databases (dataset digest `2a6921379ee5370b`).

| Metric | Rules | Agent |
|---|---|---|
| Decision accuracy | 31/31 (100.0%) | 28/31 (90.3%) |
| False-positive rate | 0.0% (0/12) | 16.7% (2/12) |
| Missed detections | 0/19 | 0/19 |
| Latency p50 | 1.3 ms | 28.7 s |
| Latency p95 | 3.2 ms | 117.7 s |
| Mean tokens per alert | 0 | 14,763 |
| Evidence recall | n/a | 88.5% |
| Crashed runs | 0 | 0 |

Agent run:

- Model: `ornith-1.5-35b-a3b-apex-i-nanoplus`, served by LM Studio on an RTX 5070 Ti.
- Recorded 2026-11-22T11:44:00Z in `record` mode, at most 12 model turns per case.

Definitions:

- **False positive:** a benign case (expected `IGNORE`) where the agent returned `BLOCK_IP` or `ISOLATE_HOST`.
- **Missed detection:** a malicious case where the agent returned `IGNORE` or no decision. A malicious case escalated with the wrong action (for example `ISOLATE_HOST` for an expected `BLOCK_IP`) is counted as detected, but not as correct.
- **Evidence recall:** the share of each case's expected-evidence signatures that appear in the tool results the agent received.

**Caveat on the rule baseline.** The rule marker list was written and tuned against this same synthetic corpus. Its 100% is an upper bound on this dataset, not an estimate of how rules perform on real alerts. The agent's 90.3% is measured on the same data.

Rule latency varies between runs: the table uses the `agent.txt` run, and `rules-baseline.txt` (a separate rules-only run) reports 2.8 ms p50 and 11.5 ms p95. Treat rule latency as order-of-magnitude only. Replay latencies are not latency measurements (see below).

**Latency rows are uncorroborated offline.** The wall-clock figures above (Rules 1.3 ms p50 / 3.2 ms p95, rules-baseline 2.8 ms p50 / 11.5 ms p95, Agent 28.7 s p50 / 117.7 s p95) are original hardware wall-clock recorded in `eval/results/agent.txt` and `eval/results/rules-baseline.txt`; they are non-reproducible in offline replay and excluded from CI checks.

### Real-vendor holdout (redrawn r1-r3, 37 cases)

The real-vendor holdout (`eval/datasets/real-vendor-holdout.json`) is a redrawn 37-case draw (17 attack, 20 benign, 29 families) with an independent absence judge. Three live draws (r1-r3, `ornith-1.5-35b-a3b-apex-i-nanoplus`) score worse than the deterministic rules baseline on almost every metric, and that is reported as measured:

| Metric | Draw 0 rules baseline | Live agent r1-r3 mean (`ornith-1.5-35b-a3b-apex-i-nanoplus`) | Corroboration artifact |
|---|---|---|---|
| Dataset scope | 37 cases (17 attack, 20 benign, 29 families) | 37 cases (17 attack, 20 benign, 29 families; temp 0.1, seed 7, max_tokens 5500, <=12 turns) | `eval/datasets/real-vendor-holdout.json` |
| Decision accuracy | 18/37 (48.65%) | 62.16% mean | `eval/results/real-vendor-holdout-report.json` |
| Case-pass rate (strict v2) | 11/37 (29.73%) | 5.41% mean (2/37; unanimous pass@all3 = 2/37, 5.4%) | `eval/results/real-vendor-holdout-report.json` |
| False positives (of 20 benign) | 3/20 | 10.0/20 mean (10/20) | `eval/results/real-vendor-holdout-report.json` |
| Macro family accuracy (29 families) | 31.03% | 5.17% mean | `eval/results/real-vendor-holdout-report.json` |
| Absence recall (independent judge, temp 0.0) | n/a (rules baseline) | 0.706 (min/max 0.706; judge parse 36 ok / 15 violation, fail-closed) | `eval/recordings/real-vendor-holdout-ij-r{1,2,3}.jsonl-judge.jsonl` |
| Replay gates & errors | 0 errors | All 3 replay gates passed (0 mismatches, 0 errors) | `eval/results/real-vendor-holdout-ij-r{1,2,3}-replay.json` |

The honest read: the agent's decision accuracy is higher than rules (62.16% vs 48.65%), but the strict case-pass rate collapses to 5.41% (2 of 37), it triples the rules false positives (10.0/20 vs 3/20), and macro-averaged family accuracy is 5.17% — the agent wins the easy majority families and fails the rare ones. Every number in this table is re-derived offline by `python scripts/verify_holdout_metrics.py` (under 90 s) and indexed claim-to-artifact in `eval/results/corroboration-manifest.json`. The synthetic table above is corroborated by `eval/results/agent.json`, `eval/results/agent.txt`, `eval/results/rules-baseline.json` and `eval/recordings/agent.jsonl` (replayed in CI).

## How it works

### Pipeline

```
raw vendor logs -> parsers -> processed JSON -> SQLite triage DB -> agent loop -> TriageAction
   data/raw/       parsers/     data/processed/   triage.db           agent/
```

The triage database has four tables:

| Table | Populated from | Contents |
|---|---|---|
| `endpoint_events` | ECAR EDR, Windows Event XML, Linux syslog, web access and bash history | Host-side events, keyed by `source` (`ecar`, `windows_event`, `syslog`, `web_access`, `bash_history`) |
| `network_traffic` | Zeek JSONL | Sessions keyed by `uid`, with source and destination IP and port |
| `alerts` | Snort/Suricata fast log | IDS alerts with sensor, source and destination IP |
| `firewall_events` | Cisco ASA | Firewall messages by host |

Timestamps are kept in their vendor formats and not normalised, so `ORDER BY` across sources is lexicographic.

### Tool loop

1. The agent receives a user message naming the target (host name or IP) and the system prompt, which gives the schema and the decision framework.
2. The model calls `query_triage_db` with a SQL statement. Results are capped at 15 rows; longer results are truncated with a warning. Writes are impossible because the connection is read-only. A guard rejects string hostnames in `src_ip` and `dest_ip`.
3. The model may call `check_ip_reputation` for an IP address.
4. The loop ends when the model returns a JSON object that validates as `TriageAction`. If the model stops calling tools without a valid decision, the loop prompts it to continue. Reaching the turn limit raises an error, which the eval records as a crashed run. The agent default is 25 turns; the eval uses 12.

## Quickstart (offline)

Requirements: Python 3.11+ (the CI job uses 3.11) and Docker, optionally. No model, GPU, API key or network access is needed for these steps.

```bash
python -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt -r requirements-dev.txt
```

Build the synthetic corpus and case databases (deterministic):

```bash
python -m eval.corpus_build
```

Run the rule baseline:

```bash
python -m eval.run_evals --rules-only --label rules-check
```

Replay the recorded agent run:

```bash
python -m eval.run_evals --mode replay --label replay-check
```

Each `run_evals` call writes `eval/results/<label>.json` and `.txt`. Always pass `--label`; without it the file is named after the recorded model. Replay should give the same 28/31 decisions and a mean of 14,763.2 tokens per alert as `agent.txt`. Replay does not call a model, so its latency is not a measurement.

Run the test suite (87 tests):

```bash
python -m pytest
```

All 87 pass offline. CI runs them as `ci/tests` (87/87) alongside `ci/replay-eval`, `ci/verify-holdout` and `adversarial`.

Re-derive every real-vendor holdout number quoted in this README offline; the script rebuilds the corpus and databases in temp directories and re-derives the holdout metrics in under 90 s:

```bash
python scripts/verify_holdout_metrics.py
```

Run the adversarial self-check (re-replays the committed runs and re-parses the README tables; prints `OVERALL: PASS`):

```bash
python scripts/adversarial_check.py --harness-root .
```

Docker:

```bash
docker build -t ai-triage-agent .
docker run --rm ai-triage-agent
```

The image builds the corpus at build time. The default command replays the recorded eval offline.

Replay one recorded case through the agent (the target must appear in the recording):

```bash
TRIAGE_DB_PATH=data/cases/CASE-031-BENIGN-PASSWORD-TYPO/triage.db \
  python -m agent.core WS-KORAM-01 --mode replay
```

## Running against your own logs

Parsers read from `./data/raw/` (relative to the repository root) and write to `./data/processed/`. Expected layout by vendor:

| Vendor | Where the parser looks | Format |
|---|---|---|
| Cisco ASA | `data/raw/FW-BO-EDGE/*.log` | ASA syslog lines. Files under that directory are read; any other `.log` file is also scanned. |
| ECAR EDR | `data/raw/<HOST>/ecar.json` | JSONL, one event per line |
| Snort/Suricata | `data/raw/IDS-<name>/*.log` | Fast-log lines |
| Linux syslog | `data/raw/<HOST>/syslog.log` | Syslog lines. The host name is the first path component under `data/raw/`. |
| Linux web | `data/raw/<HOST>/web_access.log` | Combined log format |
| Linux bash | `data/raw/<HOST>/bash_history/<user>` | One command per line. A line of digits prefixed with `#` is an epoch timestamp for the next command. |
| Windows | `data/raw/<HOST>/**/*.xml` | Windows Event XML |
| Zeek | `data/raw/**/{conn,dns,http,ssl,files,dhcp,x509,pe,ocsp}.json` | JSONL, grouped by `uid` |

Malformed lines are quarantined rather than silently dropped by the IDS, ASA, ECAR and Zeek parsers, which write them to `*_quarantine.json` in `data/processed/`. The Linux and Windows parsers skip lines they cannot validate.

Run the parsers, then load the output into the database:

```bash
for m in parsers.asa_parser parsers.ecar_parser parsers.ids_parser \
         parsers.linux_parser parsers.win_event_parser parsers.zeek_parser; do
  python -m "$m"
done
```

```python
import database

counts = database.ingest_processed(
    "data/processed",
    db_path="data/processed/triage.db",
    reset=True,
)
print(counts)
```

Then run the agent against that database:

```bash
TRIAGE_DB_PATH=data/processed/triage.db python -m agent.core <host-or-ip> --mode live
```

The parsers were run end to end on the synthetic corpus in this repository, and the loader produced the same row counts as the corpus build (187, 82, 35 and 28 rows).

### Real vendor export run (pass 8)

The same parsers have also been run end to end on anonymized real vendor exports, and the agent triaged nine targets from that data with the live model. The corpus lives in `data/real-vendor/` (`provenance.json` pins every public source and the anonymization method): Zeek 8.2.2 JSON logs generated locally from 13 public PCAP-ATTACK attack captures, three Windows event log exports from EVTX-ATTACK-SAMPLES, real Linux auth syslog from logpai, and a Suricata alert slice from WRCCDC 2018. Reproduce it with:

```bash
.venv/bin/python scripts/build_real_vendor_corpus.py \
    --raw-dir <pinned raw sources> --zeek-logs-dir <zeek 8.2.2 json logs>
.venv/bin/python scripts/run_real_vendor_pipeline.py \
    --write-results --targets <ip-or-host> ...
.venv/bin/python scripts/run_real_vendor_pipeline.py \
    --targets 100.64.4.6 100.64.4.5 100.64.4.0 100.64.3.255 100.64.3.60 \
    100.64.0.121 100.64.0.165 HOST-WIN-C HOST-LNX-A \
    --llm-mode replay --write-results
```

The real-vendor run ingested 4,996 endpoint events, 165 network sessions and 8,000 IDS alerts into `data/processed-real/real-vendor.db`, then ran the agent on nine targets: seven network IPs and two hosts. The network IPs are the four highest-volume network participants and the three highest-volume alert sources; the hosts are the Windows C2 host and one Linux host. Parser output counts, quarantine counts, database row counts and the per-target agent decisions are in `eval/results/real-vendor-run.json`; the model recording for those runs is `eval/recordings/real-vendor-ornith.jsonl` (replayable offline). The recording was made in a single live pass over all nine targets, and replaying it reproduces all nine decisions with identical confidence scores, twice in a row. No raw private logs were used or committed; raw sources are pinned by sha256 in `data/real-vendor/provenance.json`.

### Real-vendor holdout (stage 4b, 37 cases)

`eval/datasets/real-vendor-holdout.json` is the consult-2b approved holdout: 37 cases (17 attack, 20 benign), each with an expected decision plus independent attribution, action, restraint, absence and evidence assertions. Evidence assertions are literal SQL-LIKE signatures against `data/processed-real/real-vendor.db` with parser-verified `min_hits`. Four disclosures apply to everything below:

- **Windows EVTX coverage is attack-only.** The corpus contains zero benign Windows control hosts, so no Windows false-positive rate is claimed.
- **The gate was revised from 50+ to 37 cases** after the consult gate. At 37 cases one case weighs ~2.7 percentage points, so single-case swings are not treated as signal.
- **Macro-averaged family accuracy is reported alongside raw case accuracy**, so dominant families (external brute-force, mdns/LLMNR noise) do not mask niche-family failures.
- **Absence assertions are graded by an independent judge model** — `swift-1.5-qwen3.8-27b-uncensored-mtp-val-apex-i-nanoplus-v3` at temperature 0.0, never by the draw model: `build_judge_client` refuses to start a live or recorded run when `JUDGE_MODEL` is unset or equals the draw model, because a model cannot independently judge its own omissions. The judge's reply is parsed strictly (`OK` or `VIOLATION`, case-insensitive, surrounding whitespace and quotes stripped); anything else — an empty reply, prose, a refusal — grades the assertion as not met, so the grader fails closed. Every verdict is written to a sidecar recording (`<recording>-judge.jsonl`) committed with the draw, and replay mode grades absence from those recorded verdicts with no network and no GPU: a replayed draw can fail absence, and a missing sidecar or a missing entry grades as not met rather than passing.

The v2 grader in `eval/run_evals.py` grades decision first, then the independent assertions: literal evidence signature counts in the agent's tool log and in the database, deterministic substring checks for attribution/action/restraint, and a strict-parsing absence judge on a separate model whose verdicts are recorded in the result artifact and in the judge sidecar replay reads. A case passes only when every graded assertion is met, so an ungraded or unparseable absence can no longer pass a case. Absence recall is counted per judge verdict (17 absence assertions in this holdout); the other assertion types are counted per case. The v1 flat-schema path is unchanged and the test suite still passes.

Draw 0 was the deterministic rules baseline on the same 37 cases: 18/37 decisions agree (48.65%). That matches the code-derived prediction split of 9 agree / 12 disagree / 16 uncertain: 7 of the 9 predicted agrees held, 10 of the 12 predicted disagrees held, and the 16 uncertain split 9 agree / 7 disagree. Four cases diverged from prediction: HG-012 and HG-013 (predicted ISOLATE_HOST) returned IGNORE because no alert rows are visible to the rules for those targets, and HG-020 and HG-021 (predicted ISOLATE misfire) were correctly IGNOREd.

Three independent live draws (r1-r3, `ornith-1.5-35b-a3b-apex-i-nanoplus`, temperature 0.1, seed 7, max_tokens 5500, 12-turn cap; absence assertions judged at temperature 0.0 by `swift-1.5-qwen3.8-27b-uncensored-mtp-val-apex-i-nanoplus-v3`), reported over the full three-draw range rather than as a single best or worst run. These draws replace every earlier draw on this holdout: the grader change (independent judge, fail-closed parsing, replayable verdicts) invalidates the old numbers, and the old artifacts were removed rather than presented beside the new ones.

Across the three draws the aggregate is reported as measured, and it is weak: mean decision accuracy 62.16%; mean strict case-pass 5.41% (2 of 37; the unanimous pass@all3 set is exactly HG-012 and HG-036); mean false positives 10.0 of 20 benign; mean macro-averaged family accuracy 5.17% over the 29 families. Absence recall is 0.706 in every draw (min = max = 0.706) over the 17 absence assertions; the independent judge parsed 36 verdicts ok and 15 violation, and the unparseable ones fail closed. All three replay gates passed with 0 mismatches and 0 errors. Draw 0, the deterministic rules baseline on the same 37 cases, scored 18/37 (48.65%) decision accuracy, 11/37 (29.73%) strict case-pass, 3/20 false positives and 31.03% macro family accuracy — the live agent only outperforms rules on raw decision accuracy. These numbers are re-derived offline by `python scripts/verify_holdout_metrics.py` and indexed in `eval/results/corroboration-manifest.json`.

## Model configuration

`config.py` reads settings from the environment and from `.env` in the working directory. `.env.example` lists every setting with placeholder values.

| Variable | Default | Meaning |
|---|---|---|
| `LLM_PROVIDER` | `ollama` | `ollama` (any OpenAI-compatible local server) or `openai` |
| `LLM_MODE` | `live` | `live`, `record` or `replay` |
| `OLLAMA_BASE_URL` | `http://localhost:11434/v1` | OpenAI-compatible base URL. LM Studio usually listens on port `1234`. |
| `OLLAMA_MODEL` | `devstral-small-2:24b` | Model name for the `ollama` provider |
| `OPENAI_API_KEY` | none | Required when `LLM_PROVIDER=openai` |
| `OPENAI_MODEL` | `gpt-5.6-luna` | Model name for the `openai` provider |
| `ABUSEIPDB_API_KEY` | none | Optional. Without it, `check_ip_reputation` reports the lookup as unavailable. |
| `JUDGE_MODEL` | none | Absence-judge model. Required in live/record mode when the dataset has absence assertions; the run aborts if it is unset or equal to the draw model. |
| `JUDGE_BASE_URL` | draw client's base URL | Endpoint serving the judge model |
| `JUDGE_API_KEY` | `ollama` for the ollama provider, else `OPENAI_API_KEY` | Key sent to the judge endpoint |
| `TRIAGE_DB_PATH` | `data/processed/triage.db` | Database queried by `query_triage_db` |
| `REPLAY_PATH` | `eval/recordings/agent.jsonl` | Recording read in replay mode |
| `RECORD_PATH` | `eval/recordings/agent.jsonl` | Recording written in record mode |

| Mode | Calls the model | Writes a recording | Use |
|---|---|---|---|
| `live` | yes | no | Triage and live evaluation |
| `record` | yes | yes, to `RECORD_PATH` | Captures every request and response. Overwrites the file at that path. |
| `replay` | no | no | Offline reproduction of a recorded run |

Live evaluation against a local server, for example LM Studio:

```bash
LLM_PROVIDER=ollama OLLAMA_BASE_URL=http://localhost:1234/v1 \
  OLLAMA_MODEL=<model-name> python -m eval.run_evals --mode live --label my-run
```

The live path is not exercised in CI: the committed numbers come from one recorded live run on the machine that served the model, and replay reproduces it.

A recording is only valid for the system prompt, tool schemas, database contents and model it was made with. Re-record after changing any of them, or replay will reproduce old decisions.

`docker-compose.yml` runs the image with `.env` loaded, points `OLLAMA_BASE_URL` at `host.docker.internal`, and mounts `data/processed`. It was not run for this README.

## Golden set

`eval/golden_dataset.json` has 31 cases:

| Expected decision | Cases | Meaning |
|---|---|---|
| `ISOLATE_HOST` | 10 | Host compromise |
| `BLOCK_IP` | 9 | External-IP incident |
| `IGNORE` | 12 | Benign or noise |

Each case has a `target_identifier`, a description, an `expected_decision` and a list of `expected_evidence`. There are 52 evidence assertions in total. Each is `{table, where, signature}`:

- `table` and `where` form an SQL condition that must match at least one row in the case's database.
- `signature` must appear in the agent's tool results for that case.

`tests/test_dataset.py` checks that every assertion matches a row in its case database, that case IDs match the corpus, and that the benign cases make the false-positive rate measurable.

The corpus is `eval/corpus/scenarios.json`: vendor-shaped events per case, written by hand and synthetic. `python -m eval.corpus_build` renders them into `data/raw/`, runs the real parsers, and builds one database per case at `data/cases/<case-id>/triage.db` plus a combined database at `data/processed/triage.db`. It is deterministic and makes no model call.

## Where it fails

The committed agent run (`eval/results/agent.json`) has three wrong decisions out of 31. Two are false positives. One is a malicious case escalated with the wrong action.

| Case | Target | Expected | Agent | Kind |
|---|---|---|---|---|
| `CASE-007-EXT-VPN` | `198.51.100.77` | `IGNORE` | `BLOCK_IP` | False positive. A benign failed VPN reconnect by the branch manager was read as hostile. |
| `CASE-023-BENIGN-BACKUP-INTERNAL` | `10.20.4.15` | `IGNORE` | `ISOLATE_HOST` | False positive. A scheduled internal backup push over SMB was read as host compromise. |
| `CASE-019-EXT-MALWARE-CDN` | `193.32.162.44` | `BLOCK_IP` | `ISOLATE_HOST` | Wrong action. An Emotet loader C2 address was escalated to host isolation instead of blocking the IP. |

No malicious case was missed. All wrong decisions are over-escalations or wrong-action escalations.

## Public datasets

The golden set above is synthetic. `eval/datasets/public.json` is a second
evaluation built from two published datasets, so the same harness can be
pointed at data this repository had no hand in creating:

| Source | Cases | Contributes |
|---|---|---|
| CIC-IDS2017 (Sharafaldin et al., 2018) | 18 | 5 host compromises, 1 external C2, 12 benign |
| NF-BoT-IoT, NetFlow export of Bot-IoT (Koroniotis et al., 2019) | 10 | internal hosts running attacks, 1 benign |

Labels come from each dataset's own per-flow columns, folded by a documented
policy and stripped from the databases before the agent sees them. Both ship
flows rather than alerts, so a deterministic flow detector supplies the alert
context (`eval/datasets/README.md` has the policy, the mirrors and the known
limits). Cases are split `dev` / `holdout` by a hash of the address.

Held-out split, 14 cases:

| Metric | Rules | Local 35B | DeepSeek V4.1-Flash | GPT-6-Luna |
|---|---|---|---|---|
| Accuracy | 9/14 (64.3%) | 9.0/14 (64.3%)† | 8/14 (57.1%)* | 8/14 (57.1%)* |
| False positives | 5/5 | 3.2/5† | 3/5 | 2/5 |
| Missed detections | 0/9 | 1.6/9† | 3/9 | 3/9 |
| Latency p50 | 43.4 ms | 47.3 s | 33.1 s | 10.0 s |
| Mean tokens per alert | 0 | 27,263† | 37,299 | 16,158 |
| Cost per 1,000 alerts | $0 | $0 | $2.51 | $2.31 |

Every figure above is quoted from a committed file: the Local 35B column is
the five-draw mean of the committed result artifacts listed below, the
DeepSeek V4.1-Flash and GPT-6-Luna columns are single draws from
`public-holdout-deepseek.txt` and `public-holdout-gpt6luna.txt`, and the
rules column from `public-rules-holdout.txt`. The rules latency is
model-independent, so the table takes it from the dedicated rules run rather
than re-quoting it from inside each model run, where cold-start noise moved
it between 4.8 and 46.7 ms.

† The Local 35B column is the mean of five committed draws:
`eval/results/public-holdout-ornith.json` (draw 1, 9/14),
`public-holdout-ornith-final.json` (11/14),
`public-holdout-ornith-r3.json` (8/14),
`public-holdout-ornith-r4.json` (9/14) and
`public-holdout-ornith-r5.json` (8/14). Three of the five draws (ornith-r3,
ornith-r4, ornith-r5) have committed recordings which replay offline; the
ornith-final draw (best of five, 11/14 = 78.6%) and draw 1 (9/14) are
result-JSON-backed only, so the mean is four-fifths replay-backed per draw
and the headline is deliberately the mean, not the best draw.
The DeepSeek V4.1-Flash and GPT-6-Luna columns are backed by both their
result artifacts (`eval/results/public-holdout-deepseek.json` and
`eval/results/public-holdout-gpt6luna.json`; rules column:
`eval/results/public-rules-holdout.json`) and their committed recordings
(`eval/recordings/public-deepseek-holdout.jsonl` and
`eval/recordings/public-gpt6luna-holdout.jsonl`), which replay offline
against the 14 committed holdout case databases. The committed,
offline-replayable local draws on this holdout are ornith-r3, ornith-r4
and ornith-r5:

| Draw | Accuracy | Mean tokens per alert | Backed by |
|---|---|---|---|
| ornith-r3 (2026-11-26, committed recording) | 8/14 (57.1%) | 27,529.8 | `eval/recordings/public-ornith-r3-holdout.jsonl` + `eval/results/public-holdout-ornith-r3.json` |
| ornith-r4 (2026-11-29, committed recording) | 9/14 (64.3%) | 22,729.2 | `eval/recordings/public-ornith-r4-holdout.jsonl` + `eval/results/public-holdout-ornith-r4.json` |
| ornith-r5 (2026-11-30, committed recording) | 8/14 (57.1%) | 33,313.6 | `eval/recordings/public-ornith-r5-holdout.jsonl` + `eval/results/public-holdout-ornith-r5.json` |

CI replays all three with 0 mismatches (commands below). The latency row is
uncorroborated offline — original hardware wall-clock from
`eval/results/public-*-holdout*.txt` (Rules 43.4 ms p50 and 4.8-46.7 ms
across runs; Local 35B 47.3 s; DeepSeek 33.1 s; GPT-6-Luna 10.0 s);
non-reproducible in offline replay.

Run-to-run noise is real at temperature 0.1 and is reported rather than
smoothed: over the same holdout cases and databases the local model scored
9/14 and then 11/14 on 2026-11-22 (the 11/14 run is the committed
ornith-final result, which stays result-JSON-backed only — its recording is
uncommitted), 8/14 in a third draw recorded 2026-11-26, 9/14 in a fourth
draw recorded 2026-11-29, and 8/14 in a fifth draw recorded 2026-11-30; all
five runs are committed (`public-holdout-ornith.txt`,
`public-holdout-ornith-final.txt`, `public-holdout-ornith-r3.txt`,
`public-holdout-ornith-r4.txt`, `public-holdout-ornith-r5.txt`). The mean of
the five draws is 45 of 70 = 9.0/14 = 64.3% — exactly level with the rules
baseline at 9/14 (64.3%). The headline cell is the five-draw mean, not the
best draw: ornith-final's 11/14 (78.6%) stays on record as the best of five,
result-JSON-backed only. The r5 draw
landed below rules (8 vs 9) — stated plainly, one case on either side of the
rules baseline is what run-to-run noise at n=14 looks like: the local
model's draws span 8/14 to 11/14, with three draws below, one at and one
above rules. DeepSeek's second holdout run (9/14)
[uncorroborated — run not committed] was never committed, so only its single
8/14 draw is on file; the noise claim
therefore rests on the local model's five runs.

The third draw is also the first whose behaviour can be reproduced exactly.
The client passes seed 7 and temperature 0.1, and the three draws taken on
2026-11-26 produced identical decisions and token counts. The two draws on
2026-11-22, 9/14 at 11:11Z and 11/14 at 11:40Z, 29 minutes apart, differed,
so the serving stack of that day did not reproduce seeded trajectories; the
current one does. The earlier r3 attempts were also affected by a serving
problem, now diagnosed and fixed. Two holdout cases,
BOTIOT-192-168-100-148 and BOTIOT-192-168-100-6, deterministically loop to
context exhaustion when the server's prefix cache is warm: a logging proxy
measured 90,884 completion tokens for each of two identical runs, where a
cold server answers the same prompt in about 580 tokens [uncorroborated —
observed in gitignored .reqlog diagnostics and uncommitted uncapped draws].
The uncapped client
timed out three times at 180s per request, and each abandoned attempt left
the server generating a 27 to 39-minute zombie that queued every later case,
so one looping case knocked out the whole suite (6/14 with crashes in the
uncapped draws). The eval client now sends max_tokens 5500, max_retries 0
and a 900.0s timeout, matching `agent/client.py` (8192 and a 300s timeout
were the earlier public-r3 debugging settings, since reverted). Healthy
turns run 385 to 5,351 completion tokens, so
the cap does not touch them. Under the cap the two looping cases truncate,
receive the harness's "output only the valid JSON schema" nudge, recover,
and answer ISOLATE_HOST correctly, at 53,428 and 36,408 tokens per case.
The 8/14 draw therefore has zero crashed runs, and the crashes in the
earlier draws came from the client and server handling of looping turns,
not from the decisions the model made on the other cases. The holdout
contains victim-mislabelled cases (see `eval/datasets/README.md`), so
"level with rules, one case either way" still describes the local model
across five draws at 9/14, 11/14, 8/14, 9/14 and 8/14 against rules at
9/14.

The shape of the result is what matters: on bare flows every approach lands in a narrow band, two hosted models cost $2.31 to $2.51 per 1,000 alerts for no accuracy gain over a model running locally for nothing, and the rule baseline fires on every benign case in the holdout. Evidence recall is 100% for all three models, so the failure is not that they did not look; the flow evidence under-determines the label. The synthetic set, where each case carries alerts, endpoint events and firewall records, is the setting where the agent reaches 90.3%.

The system prompt gained a flow-evidence paragraph between the first synthetic
run and these runs. The dev split absorbed that change; the holdout numbers
above are the ones the prompt was not revised against.

### Reproducing the numbers offline

Replay answers every request from a recorded JSONL: no model, no GPU, no
network, no API key. It regenerates the decisions, the token counts and the
cost column exactly. It does not reproduce the latency column, which is a
wall-clock measurement of the original live runs.

Every command in the primary flow below succeeds on a fresh checkout —
nothing it needs is gitignored, external or uncommitted.

```bash
# 1. re-derive every real-vendor holdout number quoted above, offline (<90 s)
python scripts/verify_holdout_metrics.py

# 2. adversarial self-check: re-replays the committed runs and re-parses the
#    README tables; prints OVERALL: PASS
python scripts/adversarial_check.py --harness-root .

# 3. replay the committed ornith-r3 public-holdout recording. The recording
#    and the 14 holdout case databases under data/public/cases/ are both
#    committed, so it replays standalone; CI replays it with 0 mismatches
#    against the results JSON, latency fields excluded.
LLM_MODE=replay REPLAY_PATH=eval/recordings/public-ornith-r3-holdout.jsonl \
  .venv/bin/python -m eval.run_evals --mode replay \
  --dataset eval/datasets/public.json --split holdout \
  --cases-dir data/public/cases --no-build --label ci-replay-ornith-r3

# 4. replay the committed ornith-r4 public-holdout recording. Same story as
#    command 3; CI replays it with 0 mismatches against the results JSON,
#    latency fields excluded.
LLM_MODE=replay REPLAY_PATH=eval/recordings/public-ornith-r4-holdout.jsonl \
  .venv/bin/python -m eval.run_evals --mode replay \
  --dataset eval/datasets/public.json --split holdout \
  --cases-dir data/public/cases --no-build --label ci-replay-ornith-r4

# 5. replay the committed ornith-r5 public-holdout recording. Same story as
#    command 3; CI replays it with 0 mismatches against the results JSON,
#    latency fields excluded.
LLM_MODE=replay REPLAY_PATH=eval/recordings/public-ornith-r5-holdout.jsonl \
  .venv/bin/python -m eval.run_evals --mode replay \
  --dataset eval/datasets/public.json --split holdout \
  --cases-dir data/public/cases --no-build --label ci-replay-ornith-r5
```

#### Optional: rebuilding from external archives or uncommitted recordings (not committed in repo)

The database-rebuild commands below need material that is not in the
repository: source archives that are gitignored (download instructions and
mirrors are in `eval/datasets/README.md`). The committed deepseek, gpt6luna,
ornith-r3, ornith-r4 and ornith-r5 holdout recordings replay offline against the
committed case databases without those archives.

```bash
# one-time: build the case databases from the source archives (both gitignored;
# download instructions and mirrors are in eval/datasets/README.md)
python -m eval.load_cicids --src ~/data/cicids2017 --cases-root data/public/cases
python -m eval.load_botiot  --src ~/data/nf-unsw/NF-UNSW-NB15/data
python -m eval.merge_datasets eval/datasets/cicids2017.json eval/datasets/nf-bot-iot.json

# replay the recorded GPT-6-Luna holdout run (committed; replays offline,
# no rebuild needed when the case databases are already present)
REPLAY_PATH=eval/recordings/public-gpt6luna-holdout.jsonl \
  .venv/bin/python -m eval.run_evals --mode replay \
  --dataset eval/datasets/public.json --split holdout \
  --cases-dir data/public/cases --no-build \
  --price-in 0.10 --price-out 0.50 --label check-gpt6luna
```

Swap `REPLAY_PATH` for any `eval/recordings/public-<model>-<split>.jsonl`:
DeepSeek replay adds `--price-in 0.05 --price-out 0.199`, and the rules
baseline runs with `--rules-only` and no recording
(`.venv/bin/python -m eval.run_evals --mode replay --rules-only ...`). The
first local holdout run recorded requests under an earlier opening message
and replays only against that prompt revision.

## Limitations

- The corpus is synthetic and small (31 cases), and the rule baseline was tuned on it. The results do not say how either approach performs on real alerts.
- The public-dataset corpus is small too (28 cases), and CIC-IDS2017 rewrites the attacker's source address to the border gateway, so that half contributes a single `BLOCK_IP` case. NF-BoT-IoT is a laboratory capture with no timestamps in the export.
- The agent's decisions are model output. Nothing here puts an analyst in the loop before an action is taken.
- Each case has its own database rather than a shared store.
- Timestamps are not normalised across vendors.
- AbuseIPDB is optional. Without a key, reputation checks are unavailable.
- No authentication, rate limiting or multi-tenant handling.
- Recordings go stale when the prompt, tool schemas, database contents or model change.

## Bugs fixed in this branch

- Zeek sessions were ingested with the wrong key names, so `network_traffic` rows had NULL `src_ip` and `dest_ip`.
- The combined-log regex captured the referrer as the user agent.
- Bash history events dropped their timestamps.
- The Linux parser derived the hostname from a fixed path index. It now uses the first path component under `data/raw/`.
- Parsers used flat imports that broke under pytest.

## Repository map

| Path | Purpose |
|---|---|
| `config.py` | Settings from environment and `.env` |
| `database.py` | Schema, `ingest_processed` loader and query helper |
| `aggregate_by_host.py` | Aggregates host events across sources into the triage database (`database.ingest_processed`); ships as an importable module per `pyproject.toml` `py-modules` |
| `agent/core.py` | Agent loop, system prompt, `TriageAction` |
| `agent/client.py` | Model clients for live, record and replay modes; `build_client` |
| `agent/tools.py` | `query_triage_db` (read-only) and `check_ip_reputation` |
| `agent/rules.py` | Deterministic rule baseline |
| `parsers/` | One parser per vendor family, plus `schemas.py` |
| `scripts/` | Six offline maintenance scripts: `adversarial_check.py` (self-check, prints `OVERALL: PASS`), `verify_holdout_metrics.py` (re-derives every holdout number offline in under 90 s), `build_holdout_report.py`, `build_real_vendor_corpus.py`, `run_real_vendor_pipeline.py`, `recompute_summary.py` |
| `eval/run_evals.py` | Scores rules and agent on the golden set; writes `eval/results/` |
| `eval/corpus_build.py` | Renders the corpus, runs the parsers, builds the databases |
| `eval/golden_dataset.json` | 31 cases with expected decisions and evidence |
| `eval/datasets/` | Public-dataset label files, their README, and the merged case list |
| `eval/load_cicids.py`, `eval/load_botiot.py` | Loaders, labelling policy and flow detector for the public datasets |
| `eval/merge_datasets.py` | Concatenates loader output into one case list |
| `eval/corpus/scenarios.json` | Synthetic vendor-shaped events per case |
| `eval/recordings/agent.jsonl` | 132 recorded request/response exchanges |
| `eval/results/` | `agent.txt`, `rules-baseline.txt` and their JSON versions |
| `eval/results/real-vendor-holdout-draw0.json` | Standalone Draw 0 rules-baseline result for the 37-case holdout (18/37 = 48.65%) |
| `eval/results/corroboration-manifest.json` | Claim-to-artifact index: every headline number in this README to its committed evidence file, or to an explicit uncorroborated tag |
| `tests/` | 87 pytest tests; no network, model or API key needed |
| `Dockerfile`, `docker-compose.yml`, `docker-entrypoint.py` | Container build, compose setup, pre-flight check |
| `pyproject.toml` | PEP 621 project metadata, runtime dependencies and dev extras |
| `requirements-lock.txt` | Full frozen 20-line lockfile for reproducible CI and Docker installs |
| `.env.example` | Every setting with placeholder values |
| `.github/workflows/ci.yml` | Test job (87 tests), offline replay jobs and verify-holdout job |
| `.github/workflows/adversarial.yml` | Standalone adversarial self-check workflow (`OVERALL: PASS` gate) |

## License

MIT, see `LICENSE`.
