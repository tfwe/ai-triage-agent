# Evaluation methodology

This document holds the audit detail excluded from the README's headline summary: hardware-dependent wall-clock timing, multi-draw variance, debugging postmortems, and evaluation pass history. Wall-clock timing is **hardware-dependent and non-reproducible**—every latency figure below was measured on the machine serving the live model and cannot be reproduced by offline replay (no model, GPU, or network). All figures are quoted from committed artifacts in `eval/results/` and `eval/recordings/` (indexed across 19 claims in `eval/results/corroboration-manifest.json` at HEAD `a8c267e`), except where an explicit recomputation is noted.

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

**Draw 0 (rules baseline):** `18/37 (48.65%)` decision accuracy, `11/37 (29.73%)` strict case-pass, `3/20` benign false positives, and `31.03%` macro family accuracy. Decision agreement matched the code-derived prediction split (`9` agree / `12` disagree / `16` uncertain): `7/9` predicted agrees held, `10/12` predicted disagrees held, and `16` uncertain split `9` agree / `7` disagree. Four cases diverged: `HG-012` and `HG-013` (predicted `ISOLATE_HOST`) returned `IGNORE` because no alert rows were visible to rules, while `HG-020` and `HG-021` (predicted `ISOLATE` misfire) were correctly `IGNORE`d.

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
