"""Fail-closed judge sidecars for eval draws.

A completed draw (record or live mode) writes a sibling JSON sidecar next to
its result file: <result>.judge.json (public-holdout-ornith-r8.json gets
public-holdout-ornith-r8.judge.json). The sidecar records the draw id, the
SHA-256 of the parent result file, the recording file plus its SHA-256 when a
recording was written, judge metadata (judge_model / judge_base_url, read from
the JUDGE_MODEL / JUDGE_BASE_URL settings -- the API key value is NEVER
written, only whether one is set), a UTC timestamp, and the per-case verdicts.

On the public tier no judge server is configured (JUDGE_MODEL unset), so the
sidecar records judge_configured=false with empty verdicts -- a valid,
complete sidecar for its tier.

The validator backs the judged gate (--require-judge-sidecar on
eval.run_evals): when judging is required it refuses to score with a non-zero
exit whenever the sidecar is missing, schema-invalid, hash-mismatched against
its parent result file or recording, or carries incomplete/errored verdicts.
When the flag is off (public tier default) nothing checks anything and every
existing path behaves exactly as before.
"""
from __future__ import annotations

import hashlib
import json
import os
from datetime import datetime, timezone

from config import settings

SCHEMA_NAME = "judge-sidecar"
SCHEMA_VERSION = 1
SIDECAR_SUFFIX = ".judge.json"

# Streaming chunk: result files can be tens of MB.
_CHUNK = 1 << 16

REQUIRED_KEYS = (
    "schema",
    "schema_version",
    "draw_id",
    "mode",
    "parent_result",
    "parent_result_sha256",
    "recording_path",
    "recording_sha256",
    "judge_model",
    "judge_base_url",
    "judge_api_key_set",
    "judge_configured",
    "recorded_at",
    "verdicts",
)

VALID_VERDICTS = ("ok", "violation")


def sha256_file(path: str) -> str:
    """Streaming SHA-256 of a file (constant memory, any size)."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(_CHUNK), b""):
            digest.update(chunk)
    return digest.hexdigest()


def sidecar_path_for(result_path: str) -> str:
    """The sidecar sits next to its result file: public-holdout-ornith-r8.json
    gets public-holdout-ornith-r8.judge.json."""
    path = str(result_path)
    return path[: -len(".json")] + ".judge.json" if path.endswith(".json") else path + ".judge.json"


def judge_metadata() -> dict:
    """Judge configuration for the sidecar. The API key value is never
    included -- only whether one is set."""
    model = settings.judge_model
    base_url: str | None = None
    if model:
        if settings.llm_provider == "ollama":
            base_url = settings.judge_base_url or settings.ollama_base_url
        else:
            base_url = settings.judge_base_url or settings.openai_base_url
    else:
        base_url = settings.judge_base_url
    return {
        "judge_model": model,
        "judge_base_url": base_url,
        "judge_api_key_set": bool(settings.judge_api_key),
    }


def collect_verdicts(rows: list[dict]) -> list[dict]:
    """Per-case verdicts from a draw's graded rows: one entry per case with
    its absence outcome, its crash error (if any) and the per-assertion
    judge verdicts. A case the judge never graded (no absence assertions or
    a crashed run) is recorded as such so the validator can fail closed."""
    verdicts: list[dict] = []
    for row in rows:
        verdicts.append({
            "case_id": row.get("id"),
            "absence_ok": row.get("absence_ok"),
            "error": row.get("error"),
            "assertions": [
                {
                    "case_id": rec.get("case_id"),
                    "assertion_index": rec.get("assertion_index"),
                    "verdict": rec.get("judge_parse"),
                    "ok": rec.get("ok"),
                }
                for rec in (row.get("absence_judge") or [])
            ],
        })
    return verdicts


def write_judge_sidecar(
    result_path: str,
    draw_id: str,
    mode: str,
    rows: list[dict] | None = None,
    recording_path: str | None = None,
) -> str:
    """Write <result>.judge.json next to a freshly written result file and
    return the sidecar path.

    judge_configured reflects whether a judge server was configured for this
    draw (JUDGE_MODEL set): on the public tier it is false and the verdicts
    list is empty, which is a valid, complete sidecar for its tier.
    """
    configured = bool(settings.judge_model)
    payload = {
        "schema": SCHEMA_NAME,
        "schema_version": SCHEMA_VERSION,
        "draw_id": draw_id,
        "mode": mode,
        "parent_result": os.path.basename(result_path),
        "parent_result_sha256": sha256_file(result_path),
        "recording_path": recording_path,
        "recording_sha256": (
            sha256_file(recording_path)
            if recording_path and os.path.exists(recording_path) else None
        ),
        **judge_metadata(),
        "judge_configured": configured,
        "recorded_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "verdicts": collect_verdicts(rows or []) if configured else [],
    }
    path = sidecar_path_for(result_path)
    with open(path, "w", encoding="utf-8") as handle:
        json.dump(payload, handle, indent=2)
    return path


def validate_judge_sidecar(
    result_path: str, sidecar_path: str | None = None
) -> list[str]:
    """Validate the sidecar paired with a result file. Returns the list of
    problems (empty = a valid, complete sidecar for its tier)."""
    path = sidecar_path or sidecar_path_for(result_path)
    if not os.path.exists(path):
        return [f"missing judge sidecar: expected {path!r} next to the result file"]
    try:
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
    except (OSError, json.JSONDecodeError) as exc:
        return [f"unreadable judge sidecar {path!r}: {exc}"]
    if not isinstance(data, dict):
        return [f"schema: sidecar {path!r} must be a JSON object"]

    problems: list[str] = []
    for key in REQUIRED_KEYS:
        if key not in data:
            problems.append(f"schema: missing required key {key!r}")
    if data.get("schema") != SCHEMA_NAME:
        problems.append(f"schema: unknown schema {data.get('schema')!r}")
    if data.get("schema_version") != SCHEMA_VERSION:
        problems.append(f"schema: unsupported schema_version {data.get('schema_version')!r}")
    if "judge_api_key" in data and data["judge_api_key"] not in (None, False):
        problems.append("schema: sidecar must never carry a judge API key value")
    if data.get("judge_api_key_set") not in (True, False):
        problems.append("schema: judge_api_key_set must be a boolean")

    parent = data.get("parent_result")
    expected_parent = os.path.basename(result_path)
    if parent != expected_parent:
        problems.append(
            f"schema: sidecar names parent result {parent!r}, expected {expected_parent!r}")
    if not os.path.exists(result_path):
        problems.append(f"parent result file {result_path!r} not found")
    elif data.get("parent_result_sha256") != sha256_file(result_path):
        problems.append(
            f"sha256 mismatch against parent result file {result_path!r}: "
            f"sidecar records {data.get('parent_result_sha256')!r}, "
            f"file hashes to {sha256_file(result_path)!r}")

    recording = data.get("recording_path")
    recording_sha = data.get("recording_sha256")
    if recording:
        if not os.path.exists(recording):
            problems.append(f"recording file {recording!r} not found")
        elif recording_sha != sha256_file(recording):
            problems.append(
                f"sha256 mismatch against recording {recording!r}: "
                f"sidecar records {recording_sha!r}, file hashes to "
                f"{sha256_file(recording)!r}")
    elif recording_sha:
        problems.append("schema: recording_sha256 set without recording_path")

    verdicts = data.get("verdicts")
    if not isinstance(verdicts, list):
        problems.append("schema: 'verdicts' must be a list")
        return problems

    if data.get("judge_configured") is False:
        # Public tier: no judge server configured, empty verdicts -- complete.
        if verdicts:
            problems.append(
                "schema: judge_configured is false but per-case verdicts are present")
    elif data.get("judge_configured") is True:
        if not verdicts:
            problems.append(
                "incomplete verdicts: judge_configured is true but no per-case "
                "verdicts were recorded")
        for entry in verdicts:
            if not isinstance(entry, dict):
                problems.append(f"schema: verdict entry is not an object: {entry!r}")
                continue
            case_id = entry.get("case_id")
            if entry.get("error"):
                problems.append(
                    f"errored verdict for case {case_id!r}: {entry['error']}")
            elif entry.get("absence_ok") not in (True, False):
                problems.append(
                    f"incomplete verdicts for case {case_id!r}: absence outcome "
                    f"was never graded ({entry.get('absence_ok')!r})")
            assertions = entry.get("assertions")
            if not isinstance(assertions, list) or not assertions:
                problems.append(
                    f"incomplete verdicts for case {case_id!r}: no per-assertion "
                    "verdicts recorded")
                continue
            for item in assertions:
                if item.get("ok") not in (True, False):
                    problems.append(
                        f"incomplete verdict for case {case_id!r} assertion "
                        f"{item.get('assertion_index')!r}: ok={item.get('ok')!r}")
                if item.get("verdict") not in VALID_VERDICTS:
                    problems.append(
                        f"incomplete verdict for case {case_id!r} assertion "
                        f"{item.get('assertion_index')!r}: "
                        f"verdict={item.get('verdict')!r}")
    else:
        problems.append(
            f"schema: judge_configured must be a boolean, got {data.get('judge_configured')!r}")
    return problems


def require_judge_sidecar(
    result_path: str, sidecar_path: str | None = None
) -> None:
    """The fail-closed judged gate. Raises SystemExit (non-zero) listing every
    problem when the sidecar is missing, schema-invalid, hash-mismatched
    against its parent result file or recording, or carries incomplete or
    errored verdicts. A valid sidecar (including a public-tier sidecar with
    judge_configured=false) passes; nothing here ever falls back to an
    unjudged score."""
    problems = validate_judge_sidecar(result_path, sidecar_path)
    if problems:
        raise SystemExit(
            f"judge sidecar validation failed for {result_path!r}; refusing to "
            "score:\n  - " + "\n  - ".join(problems)
        )