# Evaluation methodology

This document holds the audit detail excluded from the README's headline summary: hardware-dependent wall-clock timing, multi-draw variance, debugging postmortems, and evaluation pass history. It also holds the operational reference relocated from the former README audit log: metric definitions, per-tier detail, the protocol split, limitations, the configuration and CLI reference, the own-logs guide, and the detailed repository map. The README keeps the compact three-tier table and the headline disclosures. Wall-clock timing is **hardware-dependent and non-reproducible**—every latency figure below was measured on the machine serving the live model and cannot be reproduced by offline replay (no model, GPU, or network). All figures are quoted from committed artifacts in `eval/results/` and `eval/recordings/` (indexed across 19 claims in `eval/results/corroboration-manifest.json` at HEAD `79d4ffe`), except where an explicit recomputation is noted.

A per-case rules-vs-agent error matrix and the hybrid-routing frontier over the six distinct public-holdout trajectories are derived offline from the same committed result JSONs in [docs/complementarity.md](complementarity.md).

## Wall-clock timing (hardware-dependent, non-reproducible)

### Synthetic golden set (31 cases)

Recorded in `eval/results/agent.txt` and `eval/results/rules-baseline.txt`; excluded from README results, CI, and `scripts/adversarial_check.py` section 3 checks:

- **Rules (`agent.txt`):** `1.3 ms` p50 / `3.2 ms` p95.
- **Rules, rules-only run (`rules-baseline.txt`):** `2.8 ms` p50 / `11.5 ms` p95. Rule latency varies across runs; treat as order-of-magnitude only.
- **Agent (`agent.txt`):** `28.7 s` p50 / `117.7 s` p95.

### Public-flow holdout (14 cases)

Recorded in `eval/results/public-*-holdout*.txt`:

- **Rules:** `43.4 ms` p50 from the dedicated rules run (`public-rules-holdout.txt`), rather than inside per-model runs where cold-start noise moved it between `4.8` and `46.7 ms`.
- **DeepSeek V4.1-Flash:** `33.1 s` p50.
- **GPT-6-Luna:** `10.0 s` p50.
- **Local 35B:** The eight recorded draw summaries (`public-holdout-ornith-r3.txt` through `public-holdout-ornith-r10.txt`) report agent p50 latencies of `34,538.2 ms` (`r3`), `45,365.4 ms` (`r4`), `49,401.7 ms` (`r5`), `270,666.3 ms` (`r6`), `213,440.2 ms` (`r7`), `30,885.3 ms` (`r8`), `31,804.9 ms` (`r9`), and `31,843.4 ms` (`r10`). **Recomputed eight-draw mean:** `(34,538.2 + 45,365.4 + 49,401.7 + 270,666.3 + 213,440.2 + 30,885.3 + 31,804.9 + 31,843.4) / 8 = 88,493.2 ms ≈ 88.5 s`. The `r6`/`r7` p50s (`270.7 s` / `213.4 s`) reflect slower serving conditions later on `2026-11-30`; the `r8`-`r10` draws ran later the same night under healthy serving at `30.9`–`31.8 s` (`213`–`271 s` the prior night), which is a serving-state change, not a model change. The `r8`-`r10` draws are three same-outcome draws (deterministic trajectory at temp `0.1`/seed `7` on the current serving stack; distinct recording bytes), all missing `CIC-192-168-10-9`, which `r6`/`r7` caught. An earlier five-draw mean (`42.8 s`) summed the pre-recording-discipline set (`ornith`, `ornith-final`, `r3`–`r5`); those two earlier draws are historical context only (see Multi-draw variance below).

For reference, the verbatim latency rows from `eval/results/public-holdout-ornith-r3.txt`:

```
  Latency p50        72.3 ms      34538.2 ms
  Latency p95       725.9 ms     498943.0 ms
```

## Multi-draw variance (public-flow holdout, local 35B)

At temperature `0.1`, run-to-run variance is reported rather than smoothed. Across the same 14 holdout cases and databases, the local 35B model scored `8/14` on `2026-11-26` (`r3`), `9/14` on `2026-11-29` (`r4`), `8/14` on `2026-11-30` (`r5`), `9/14` twice more on `2026-11-30` (`r6`, `r7`), and `8/14` three more times on `2026-11-30` (`r8` recorded `21:56:55Z`, `r9` recorded `22:13:00Z`, `r10` recorded `22:28:59Z`). All eight recorded runs are committed (`public-holdout-ornith-r3.txt` through `public-holdout-ornith-r10.txt`), each with a committed recording.

- **Headline metric:** The eight-draw mean is `67/112` = `8.4/14 (59.8%)`, which trails the deterministic rules baseline at `9/14 (64.3%)` by `0.6` cases at `n=14`. `ornith-final` (`11/14`, `78.6%`) remains on record as the best-ever draw, but it predates the recording discipline and is excluded from the headline.
- **Effective sample size:** The eight draws collapse to `6 distinct trajectories` — `r8`, `r9` and `r10` are decision-identical and token-identical (`32,359.9` tok/alert each) under fixed temp `0.1`/seed `7` — so the eight-draw mean `67/112` = `8.4/14 (59.8%)` triple-weights one trajectory. The trajectory-weighted view over the `6` unique trajectories (`r3` `8`, `r4` `9`, `r5` `8`, `r6` `9`, `r7` `9`, and the `r8`-`r10` trajectory `8`) averages `51/6` = `8.5/14`; it is context only, and the committed headline remains the eight-draw mean.
- **Distribution vs. rules (`9/14`):** Draws (`8, 9, 8, 9, 9, 8, 8, 8`) land five below (`8/14` five times), three at (`9/14` three times), and none above—one case either side of rules is typical noise at `n=14`. The latest three draws (`r8`-`r10`) are same-outcome: identical decisions and token counts at temp `0.1`/seed `7` on the current serving stack (a deterministic trajectory; the recording bytes are distinct), all missing `CIC-192-168-10-9`, which `r6`/`r7` caught.
- **Replay backing:** All eight recorded draws (`ornith-r3` through `ornith-r10`) have committed recordings (`eval/recordings/public-ornith-r3-holdout.jsonl` through `public-ornith-r10-holdout.jsonl`) that replay offline with zero mismatches (figure-exact, verified `2026-11-30`).
- **Judge sidecars:** Judge sidecars now accompany every record/live draw (`eval/results/public-holdout-ornith-r{8,9,10}.judge.json` for the public tier); the judge is optional on the public tier, and judged-mode runs are fail-closed via `--require-judge-sidecar`.
- **Historical draws:** Two earlier result JSONs predate the recording discipline and are kept as historical context only: `public-holdout-ornith.json` (`9/14`, FP `4/5`, p50 `37.6 s`, `2026-11-22 11:11Z`) and `public-holdout-ornith-final.json` (`11/14`, FP `3/5`, p50 `47.3 s`, `2026-11-22 11:40Z`, the best-ever draw at `78.6%`). Neither has a committed recording; both are excluded from the eight-draw headline.
- **Why bare flows cluster:** All approaches land in a narrow band. Hosted models cost `$2.31` to `$2.51` per 1,000 alerts for no accuracy gain over the local model, and rules fire on every benign case (`5/5`). Evidence recall is `100%` for all three models, meaning flow data alone under-determines the label—by contrast, the synthetic set (with alerts, endpoint events, and firewall records) is where the agent reaches `90.3%`.
- **Prompt and recording validity:** A flow-evidence paragraph was added to the system prompt after the synthetic run; the `dev` split absorbed that edit while `holdout` remained untouched. Recordings are valid only for the exact prompt, tool schemas, database contents, and model that produced them; the first local holdout run used an earlier opening message and replays only against that revision.

### Error analysis: the `CIC-192-168-10-9` flip (`r6`/`r7` → `r8`-`r10`)

`r6` and `r7` caught `CIC-192-168-10-9` as `ISOLATE_HOST`; the `r8`-`r10` deterministic trajectory answers `IGNORE`, making it the second of the two `r8`-`r10` misses and the whole `9`→`8` delta. Comparing the committed `per_case` entries (`public-holdout-ornith-r6.json` vs `public-holdout-ornith-r8.json`): `r6` decided `ISOLATE_HOST` at confidence `78` with `10` tool calls, `5` turns and `43,997` tokens; `r8` decided `IGNORE` at confidence `88` with `6` tool calls, `3` turns and `19,384` tokens. `evidence_found`/`evidence_total` is `1`/`1` in both — evidence recall did not drop, and confidence was higher on the miss, not lower — so the result JSONs rule out an evidence-gathering failure or a confidence collapse, but they do not explain why the same single evidence item was read the other way; the trajectory diverged on that case. The committed recording bytes permit byte-exact replay but not causal attribution of the divergence; the honest label is serving-trajectory variance, not a model improvement or regression. No prompt or harness change is implied.

## Draw debugging postmortems

`ornith-r3` (`2026-11-26`) is the first draw with exact seeded reproducibility: with `seed 7` and temperature `0.1`, three draws on `2026-11-26` produced identical decisions and token counts. By contrast, the two `2026-11-22` draws (`9/14` at `11:11Z` and `11/14` at `11:40Z`, 29 minutes apart) diverged under that day's serving stack.

Earlier `r3` attempts also hit a serving bug, now fixed. Under the current client settings (`max_tokens 5500`, `max_retries 0`, `900.0s` timeout, matching `agent/client.py`; earlier `r3` debugging values of `8192` and `300s` were reverted), the two looping holdout cases (`BOTIOT-192-168-100-148` and `BOTIOT-192-168-100-6`) truncate at the token cap, receive the harness's "output only the valid JSON schema" nudge, recover, and correctly return `ISOLATE_HOST` at `53,428` and `36,408` tokens respectively. That gives `ornith-r3` zero crashed runs, confirming earlier crashes stemmed from client/server loop handling rather than model triage decisions.

### Operational lessons (qualitative; unbacked figures removed)

Two earlier README disclosures cited figures from gitignored `.reqlog` diagnostics and uncommitted uncapped draws with no committed artifact backing them. The lessons are retained qualitatively:

- **Warm prefix caches can turn looping turns into server stalls:** With a warm prefix cache, two holdout cases deterministically looped toward context exhaustion; an uncapped client timed out repeatedly while abandoned requests kept generating on the server, queuing later cases and crashing a large share of the suite. Capping `max_tokens` (`5500`), setting `max_retries` to `0`, and using a `900.0s` timeout forces looping turns to truncate and hit the schema nudge while leaving healthy turns untouched.
- **Never headline an uncommitted run:** A second DeepSeek holdout run was observed but never committed. Only the single committed draw (`eval/results/public-holdout-deepseek.json`, `8/14`, with its recording) is on file, so hosted-model variance claims must rest on committed draws.

## Pass history

### Real-vendor export run (pass 8)

The parsers ran end to end on anonymized public real-vendor exports in `data/real-vendor/` (`provenance.json` pins raw sources by sha256 and documents anonymization): Zeek 8.2.2 JSON logs generated locally from 13 PCAP-ATTACK captures, three Windows EVTX exports from EVTX-ATTACK-SAMPLES, Linux auth syslog from logpai, and a WRCCDC 2018 Suricata alert slice. Reproduce with:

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

The run ingested `4,996` endpoint events, `165` network sessions, and `8,000` IDS alerts into `data/processed-real/real-vendor.db`, then triaged nine targets: seven network IPs (four highest-volume network participants and three highest-volume alert sources) and two hosts (Windows C2 host and one Linux host). Counts and decisions live in `eval/results/real-vendor-run.json`, backed by `eval/recordings/real-vendor-ornith.jsonl` (single live pass; offline replay reproduced all nine decisions and confidence scores identically twice in a row).

### Real-vendor holdout (stage 4b, 37 cases)

`eval/datasets/real-vendor-holdout.json` is the consult-2b approved holdout: `37` cases (`17` attack, `20` benign, `29` families), each with an expected decision plus attribution, action, restraint, absence, and literal SQL-LIKE evidence assertions (`min_hits` verified against `data/processed-real/real-vendor.db`). Four disclosures apply:

- **Attack-only Windows EVTX:** Zero benign Windows control hosts exist in the corpus, so no Windows false-positive rate is claimed.
- **Revised gate size:** Reduced from `50+` to `37` cases after the consult gate; each case weighs `~2.7` percentage points, so single-case swings are not signal.
- **Macro family accuracy:** Reported alongside raw accuracy so dominant families (external brute-force, mdns/LLMNR noise) do not mask rare-family failures.
- **Fail-closed independent absence judge:** Graded at temperature `0.0` by `swift-1.5-qwen3.8-27b-uncensored-mtp-val-apex-i-nanoplus-v3` (never the draw model; `build_judge_client` aborts if `JUDGE_MODEL` is unset or equals the draw model). Replies are parsed strictly as `OK` or `VIOLATION` (case-insensitive, whitespace/quotes stripped); anything else fails closed. Verdicts are committed in `<recording>-judge.jsonl` for offline replay, where a missing sidecar or entry grades as not met.

The v2 grader in `eval/run_evals.py` checks decision first, then literal evidence counts in tool logs and DB, deterministic substring checks for attribution/action/restraint, and the strict absence judge (a case passes only when every assertion passes; absence recall is counted per verdict over `17` absence assertions, other types per case; v1 flat-schema path is unchanged).

**Draw 0 (rules baseline):** `21/37 (56.76%)` decision accuracy, `11/37 (29.73%)` strict case-pass, `0/20` benign false positives, and `31.03%` macro family accuracy. Refreshed by the wave-6 `classify_ip` victim-of-inbound lever (`HG-018`, `HG-019`, `HG-022` flipped `ISOLATE_HOST`→`IGNORE`); the original draw-0 (`18/37 (48.65%)`, `3/20`) remains in git history. Decision agreement matched the code-derived prediction split (`9` agree / `12` disagree / `16` uncertain; the split is the frozen pre-lever analysis, which the lever changes only on the three uncertain victim cases): `7/9` predicted agrees held, `10/12` predicted disagrees held, and the `16` uncertain split `12` agree / `4` disagree. Four cases diverged: `HG-012` and `HG-013` (predicted `ISOLATE_HOST`) returned `IGNORE` because no alert rows were visible to rules, while `HG-020` and `HG-021` (predicted `ISOLATE` misfire) were correctly `IGNORE`d.

**Live agent draws `r1-r3`:** Three draws of `ornith-1.5-35b-a3b-apex-i-nanoplus` (temp `0.1`, seed `7`, `max_tokens 5500`, `12`-turn cap; judged at temp `0.0` by `swift-1.5-qwen3.8-27b-uncensored-mtp-val-apex-i-nanoplus-v3`) replace all earlier holdout draws invalidated by the v2 judge change. Aggregate results: `62.16%` mean decision accuracy, `5.41%` mean strict case-pass (`2/37`; unanimous `pass@all3` is exactly `HG-012` and `HG-036`), `10.0/20` (`10/20`) mean benign false positives, `5.17%` mean macro family accuracy across `29` families, and `0.706` absence recall in every draw (`min = max = 0.706`; `36` ok / `15` violation, unparseable fail closed). All `3` replay gates passed (`0` mismatches, `0` errors). The agent outperforms rules only on raw decision accuracy. All figures re-derive offline via `python scripts/verify_holdout_metrics.py` and are indexed in `eval/results/corroboration-manifest.json`.

## Reference: committed public-holdout run excerpt

Verbatim excerpts for one NetFlow case (`BOTIOT-192-168-100-147`, expected `ISOLATE_HOST`) from `eval/results/public-holdout-ornith-r3.json` and `.txt` (`ornith-1.5-35b-a3b-apex-i-nanoplus`, `cases=14`, `split=holdout`, recorded `2026-11-26`; wall-clock latency is not reproduced by replay). The JSON block is the harness's per-case record (not the raw `TriageAction`); full reasoning and tool traces live in `eval/recordings/public-ornith-r3-holdout.jsonl`.

```
mode=record model=ornith-1.5-35b-a3b-apex-i-nanoplus cases=14 split=holdout dataset=1a55263e23499af0 at 2026-11-26T09:06:11Z
  [ok  ] BOTIOT-192-168-100-147 expected=ISOLATE_HOST agent=ISOLATE_HOST (501.2s, 7 tools, 16503 tok)
```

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

```
mode=record model=ornith-1.5-35b-a3b-apex-i-nanoplus cases=14 split=holdout dataset=1a55263e23499af0 at 2026-11-26T09:06:11Z

metric                      rules        agent
------------------------------------------------------
Decision accuracy            9/14         8/14
Accuracy                    64.3%        57.1%
False-positive rate        100.0%        80.0%
False positives               5/5          4/5
Missed detections             0/9          2/9
Latency p50               72.3 ms   34538.2 ms
Latency p95              725.9 ms  498943.0 ms
Mean tokens / alert           n/a      27529.8
Evidence recall               n/a       100.0%
Crashed runs                    0            0
Cost (run)                $0.0000      $0.0000
Cost / 1,000 alerts         $0.00        $0.00
```

Replaying `eval/recordings/public-ornith-r3-holdout.jsonl` (see README Quickstart) reproduces these decisions and token counts offline with no model, GPU, or network access.

## Metric definitions

- **False positive:** a benign case (expected `IGNORE`) where the agent returned `BLOCK_IP` or `ISOLATE_HOST`.
- **Missed detection:** a malicious case where the agent returned `IGNORE` or no decision. A malicious case escalated with the wrong action is counted as detected, not as correct.
- **Evidence recall:** the share of each case's expected-evidence signatures that appear in the tool results the agent received.

## Protocol split by tier, and the fail-closed judged gate

- `eval/datasets/public.json` (v1 flat schema, dataset hash prefix `1a55263e23499af029e1`, 28 cases) is decision-graded only: no case carries an `assertions` list, so the absence judge has nothing to grade. `judge_configured=false` on this tier is by design, not an omission.
- `eval/datasets/real-vendor-holdout.json` (v2) is decision plus absence-judged under `--require-judge-sidecar`, exercised end-to-end by the independent temp-0 judge on draws `ij-r1`-`r3` (see the real-vendor holdout stage-4b section above).
- The gate is fail-closed by construction: `eval.judge_sidecar.require_judge_sidecar` raises `SystemExit` (non-zero) listing every problem when a sidecar is missing, schema-invalid, hash-mismatched against its parent result file or recording, or carries incomplete or errored verdicts; nothing falls back to an unjudged score. Invoking `--require-judge-sidecar` where no judged run exists therefore refuses the run (in the v1 path the absence grades as ungraded, `absence_ok=None`) instead of passing unjudged cases: the gate working as designed. A valid v1 sidecar with `judge_configured=false` (zero assertions to grade) passes validation.
- No judged public-tier run exists, is claimed, or is planned. The public-tier judge story is the fail-closed gate plus the `public-holdout-ornith-r{8,9,10}.judge.json` sidecar files.

## Relocated README detail (audit log)

The README now carries the compact three-tier table and the headline disclosures. The blocks below hold the former README's evaluation minutiae in substance; nothing was deleted.

### Tier 1 synthetic golden set: composition, sources, and error detail

Sources: `eval/results/agent.json` (agent and rules, same run; dataset digest `2a6921379ee5370b`) and `eval/results/rules-baseline.json` / `rules-baseline.txt`. Model: `ornith-1.5-35b-a3b-apex-i-nanoplus` served by LM Studio on an RTX 5070 Ti, recorded `2026-11-22T11:44:00Z` in `record` mode (`<=12` turns per case).

The golden set (`eval/golden_dataset.json`) has 31 cases: 10 `ISOLATE_HOST` (host compromise), 9 `BLOCK_IP` (external-IP incident), and 12 `IGNORE` (benign or noise), carrying 52 evidence assertions, each `{table, where, signature}` checked against the case database by `tests/test_dataset.py`.

Per-draw wall-clock latency on this tier (Rules `1.3 ms` p50, Agent `28.7 s` p50) is hardware-dependent and excluded from the README table and CI; see the timing section above. Crashed runs on this tier: 0 (rules) and 0 (agent).

Rules-baseline caveat: the rule marker list was written and tuned against this same synthetic corpus, so its 100.0% is an upper bound here rather than an estimate of real-alert performance.

The agent's three wrong decisions in `eval/results/agent.json` (`per_case`) are two false positives and one wrong action, with zero misses:

- `CASE-007-EXT-VPN` (`IGNORE` -> `BLOCK_IP`): a benign failed VPN reconnect by the branch manager was read as hostile.
- `CASE-023-BENIGN-BACKUP-INTERNAL` (`IGNORE` -> `ISOLATE_HOST`): a scheduled internal backup push over SMB was read as host compromise.
- `CASE-019-EXT-MALWARE-CDN` (`BLOCK_IP` -> `ISOLATE_HOST`): an Emotet loader C2 address was escalated to host isolation instead of blocking the IP.

### Tier 2 public-flow holdout: dataset provenance and pricing detail

Source split: the `holdout` split of `eval/datasets/public.json` (CIC-IDS2017 and NF-BoT-IoT flows; labelling policy and known limits in `eval/datasets/README.md`). The 28-case public set draws 18 cases from CIC-IDS2017 and 10 from NF-BoT-IoT, with labels from each dataset's own per-flow columns, split `dev`/`holdout` by address hash. Evidence recall is `100%` for every model on this tier.

Hosted pricing comes from replay price flags: DeepSeek adds `--price-in 0.05 --price-out 0.199` and GPT-6-Luna `--price-in 0.10 --price-out 0.50`. Latency rows are excluded from the README table: wall-clock figures (Rules `43.4 ms` p50, Local 35B `88.5 s` eight-draw mean p50, DeepSeek `33.1 s`, GPT-6-Luna `10.0 s`) are hardware-dependent; see the timing section above.

### Tier 3 real-vendor holdout: protocol detail

Scope: 37 cases (17 attack, 20 benign, 29 families) from anonymized real vendor exports in `eval/datasets/real-vendor-holdout.json`, indexed in `eval/results/real-vendor-holdout-report.json`. Live agent runs `r1-r3` use `ornith-1.5-35b-a3b-apex-i-nanoplus` (temp `0.1`, seed `7`, `max_tokens 5500`, `<=12` turns).

- **Macro family accuracy (29 families):** Draw 0 rules `31.03%` vs. Agent r1-r3 mean `5.17%`.
- **Absence recall (independent judge, temp `0.0`):** Rules `n/a` vs. Agent `0.706` (`min/max 0.706`; judge parse `36` ok / `15` violation, fail-closed; `eval/recordings/real-vendor-holdout-ij-r{1,2,3}.jsonl-judge.jsonl`).
- **Replay gates & errors:** Rules `0` errors vs. Agent all `3` replay gates passed (`0` mismatches, `0` errors; `eval/results/real-vendor-holdout-ij-r{1,2,3}-replay.json`).

Every real-vendor figure is re-derived offline in under `90 s` by `python scripts/verify_holdout_metrics.py` (it rebuilds the corpus and databases in temp directories). Corpus and protocol history (pass 8, stage 4b, consult-2b, draw-0 checks) is in the pass-history section above.

### Methodology as deliverable (relocated from the README)

The evaluation discipline behind the tables is itself part of the deliverable: every committed holdout result has a full message-payload recording in `eval/recordings/` that replays offline and reproduces the recorded decisions and token counts exactly (wall-clock latency excluded as hardware-dependent); local-model draws run at fixed seed and temperature, and where serving-stack drift made repeated draws decision-identical, the collapse of raw draws into distinct decision trajectories is disclosed rather than averaged away; absence assertions on the real-vendor holdout are graded by an independent judge model via `--require-judge-sidecar`, with missing or unparseable verdicts grading fail-closed as not met; and the multi-draw headline is re-based honestly on both the raw-draw mean and the distinct-trajectory mean. The claim-to-artifact index for these statements is `eval/results/corroboration-manifest.json` (19 claims at HEAD `79d4ffe`), and `scripts/adversarial_check.py` recomputes the README benchmark table against the committed result JSONs on every run (sections 3 and 6). Per-case rules-vs-agent errors and the hybrid-routing frontier are in [docs/complementarity.md](complementarity.md).

### Limitations (full list, relocated)

- The synthetic corpus is small (31 cases) and the rule baseline was tuned on it; those numbers do not predict real-alert performance.
- The public-flow corpus is also small (28 cases); CIC-IDS2017 rewrites the attacker's source address to the border gateway, and NF-BoT-IoT is a lab capture.
- The real-vendor holdout has no benign Windows control hosts (so no Windows false-positive rate is claimed), and at 37 cases each case weighs `~2.7` percentage points.
- Decisions are raw model output with no analyst-in-the-loop gate before enforcement.
- Each case uses an isolated database rather than a shared store, and timestamps are normalised at the parser boundary where the vendor format carries a full date (Windows SystemTime stamps are rewritten to UTC ISO-8601 by `parsers/timestamps.py`); year-less stamps (syslog, ASA, snort fast log) and web-log CLF stamps are deliberately left verbatim.
- AbuseIPDB is optional (unavailable without a key), and there is no authentication, rate limiting, or multi-tenant isolation.
- Recordings go stale if the prompt, tool schemas, database contents, or model change; hardware-dependent wall-clock latencies are non-reproducible offline (see the timing section above).

## Configuration, modes, and CLI reference (relocated from the README)

`config.py` reads settings from the environment and from `.env` in the working directory (`.env.example` lists every setting): `LLM_PROVIDER` (`ollama` for any OpenAI-compatible local server, or `openai`), `LLM_MODE`, `OLLAMA_BASE_URL` (LM Studio usually listens on port `1234`), `OLLAMA_MODEL`, `OPENAI_API_KEY` (required when `LLM_PROVIDER=openai`), `OPENAI_MODEL`, `ABUSEIPDB_API_KEY` (optional; without it `check_ip_reputation` reports the lookup as unavailable), `JUDGE_MODEL` (required in live/record mode when the dataset has absence assertions; the run aborts if it is unset or equals the draw model), `JUDGE_BASE_URL`, `JUDGE_API_KEY`, `TRIAGE_DB_PATH` (database queried by `query_triage_db`), `REPLAY_PATH` and `RECORD_PATH` (recordings read in replay / written in record mode; both default to `eval/recordings/agent.jsonl`).

- `live`: calls the model, writes no recording; triage and live evaluation.
- `record`: calls the model and writes every request/response to `RECORD_PATH`, overwriting the file at that path.
- `replay`: no model call; offline reproduction of a recorded run.

Live evaluation against a local server, for example LM Studio:

```bash
LLM_PROVIDER=ollama OLLAMA_BASE_URL=http://localhost:1234/v1 \
  OLLAMA_MODEL=<model-name> python -m eval.run_evals --mode live --label my-run
```

The live path is not exercised in CI: the committed numbers come from recorded live runs on the machine that served the model, and replay reproduces them. A recording is only valid for the system prompt, tool schemas, database contents and model it was made with; re-record after changing any of them, or replay reproduces old decisions.

Requirements for everything below: Python 3.11+ and Docker (optional); no model, GPU, API key, or network access. The README Quickstart keeps the minimal command set; the full set:

```bash
python -m eval.corpus_build
python -m eval.run_evals --rules-only --label rules-check
python -m eval.run_evals --mode replay --label replay-check
python scripts/verify_holdout_metrics.py
```

`run_evals` replay of the golden set reproduces the `28/31` decisions and `14,763.2` mean tokens per alert of `eval/results/agent.txt`; replay latency is not a live measurement. Replay the eight committed local holdout draws r3-r10 by repeating the README replay command with `REPLAY_PATH=eval/recordings/public-ornith-r{4,5,6,7,8,9,10}-holdout.jsonl` and a matching `--label ci-replay-ornith-r<N>`; DeepSeek and GPT-6-Luna holdout recordings replay the same way, and rebuilding public case databases from gitignored source archives is optional (see `eval/datasets/README.md`). Replay one recorded synthetic case (target must appear in the recording):

```bash
TRIAGE_DB_PATH=data/cases/CASE-031-BENIGN-PASSWORD-TYPO/triage.db \
  python -m agent.core WS-KORAM-01 --mode replay
```

Docker (builds the corpus at build time and replays the recorded eval offline by default):

```bash
docker build -t ai-triage-agent .
docker run --rm ai-triage-agent
```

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

## Detailed repository map (relocated from the README)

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
- `eval/recordings/`: 18 committed files - 15 recordings plus the 3 real-vendor `-judge` verdict sidecars: the 132-exchange synthetic run (`agent.jsonl`), the committed deepseek and gpt6luna holdout runs, the eight ornith holdout draws (r3-r10), the real-vendor run, and the r1-r3 real-vendor holdout draws (dev-run recordings and `.reqlog` request logs are gitignored).
- `eval/results/`: 23 result JSONs plus 32 `.txt` summaries across all three tiers (`agent`, `rules-baseline`, `public-rules-*`, `public-dev-*`, `public-holdout-*` including the r8-r10 draws, `real-vendor-run`, `real-vendor-holdout-draw0`, `real-vendor-holdout-ij-r{1,2,3}` with `-replay` twins and `-report`), the three public-holdout judge-sidecar JSONs (`public-holdout-ornith-r{8,9,10}.judge.json`), and `corroboration-manifest.json`.
- `eval/results/corroboration-manifest.json`: Claim-to-artifact index mapping 19 headline claims to committed evidence files at HEAD `79d4ffe`.
- `docs/complementarity.md`: Per-case rules-vs-agent error matrix over the six distinct holdout trajectories, the oracle hybrid-routing frontier (post-hoc decomposition, not a runtime implementation), and the rationale for committing the 14 holdout `triage.db` files.
- `tests/`: 122 pytest tests (offline; no network, model, or API key; the agent's real turn loop is exercised against an in-process mock OpenAI-compatible server bound to localhost).
- `Dockerfile`, `docker-entrypoint.py`: Container build, pre-flight check. (A previous `docker-compose.yml` wrapper was removed: it overrode `OLLAMA_BASE_URL` with a hardcoded `host.docker.internal:11434` that matched no deployed endpoint, and no gate verified it; runtime config is passed via `-e` flags on `docker run` instead.)
- `pyproject.toml`, `requirements.txt`, `requirements-lock.txt`, `requirements-dev.txt`: Project metadata, runtime pins, frozen lockfile, dev extras.
- `.env.example`: All settings with placeholder values.
- `.github/workflows/ci.yml`: Lint, test (3.11/3.12 matrix), offline replay, verify-holdout, and docker-build jobs.
- `.github/workflows/adversarial.yml`: Standalone adversarial self-check workflow (`OVERALL: PASS` gate).
