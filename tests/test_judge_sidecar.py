"""Fail-closed judge sidecars: the writer contract and the judged gate.

A completed record/live draw writes <result>.judge.json next to its result
file. On the public tier (no JUDGE_MODEL) the sidecar records
judge_configured=false with empty verdicts -- a valid, complete sidecar for
its tier. Judged mode (--require-judge-sidecar) refuses to score with a
non-zero exit when the sidecar is missing, schema-invalid, hash-mismatched
against its parent result file or recording, or carries incomplete/errored
verdicts. Judge-off runs are unaffected: a run without sidecars still scores.

Offline and hermetic: no network beyond localhost, the judge server is never
contacted, and all runs write into tmp_path.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os

import pytest
from conftest import make_db

import eval.run_evals as run_evals
from config import settings
from eval.judge_sidecar import (
    require_judge_sidecar,
    sha256_file,
    validate_judge_sidecar,
    write_judge_sidecar,
)
from eval.run_evals import main as eval_main

# --- Helpers ----------------------------------------------------------------

def judged_settings(monkeypatch, model="judge-model-1", api_key="sk-judge-secret"):
    monkeypatch.setattr(settings, "judge_model", model)
    monkeypatch.setattr(settings, "judge_base_url", "http://judge-host:8080/v1")
    monkeypatch.setattr(settings, "judge_api_key", api_key)
    return settings


def graded_row(case_id="CASE-1", ok=True, error=None, absence_ok=None):
    return {
        "id": case_id,
        "absence_ok": (not ok) if error is None else None,
        "error": error,
        "absence_judge": [] if error else [
            {
                "case_id": case_id,
                "assertion_index": 0,
                "judge_parse": "ok" if ok else "violation",
                "ok": ok,
                "must_not_claim": ["no compromise claim"],
            },
        ],
    }


def write_result(path, body='{"schema": "v2-assertions"}'):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(body)
    return path


# --- Sidecar writer ----------------------------------------------------------

def test_public_tier_sidecar_is_valid_and_never_carries_the_api_key(
    tmp_path, monkeypatch
):
    monkeypatch.setattr(settings, "judge_model", None)
    monkeypatch.setattr(settings, "judge_api_key", None)
    result = write_result(tmp_path / "public-holdout-ornith-r8.json")

    path = write_judge_sidecar(result, draw_id="r8", mode="record")

    assert path == str(tmp_path / "public-holdout-ornith-r8.judge.json")
    assert os.path.exists(path)
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)
    assert data["judge_configured"] is False
    assert data["verdicts"] == []
    assert validate_judge_sidecar(result) == []
    require_judge_sidecar(result)  # valid, complete sidecar for its tier


def test_judged_draw_sidecar_carries_verdicts_hashes_and_validates(
    tmp_path, monkeypatch
):
    judged_settings(monkeypatch)
    result = write_result(tmp_path / "draw.json")
    recording = tmp_path / "rec.jsonl"
    recording.write_text("record\n", encoding="utf-8")

    path = write_judge_sidecar(
        result, draw_id="d1", mode="record",
        rows=[graded_row()], recording_path=str(recording),
    )
    with open(path, encoding="utf-8") as handle:
        data = json.load(handle)

    assert data["judge_configured"] is True
    assert data["draw_id"] == "d1"
    assert data["judge_model"] == "judge-model-1"
    assert data["judge_base_url"] == "http://judge-host:8080/v1"
    assert data["judge_api_key_set"] is True
    assert "sk-judge-secret" not in json.dumps(data)  # never the key value
    assert data["parent_result_sha256"] == sha256_file(result)
    assert data["recording_sha256"] == sha256_file(recording)
    assert data["verdicts"][0]["assertions"][0]["ok"] is True
    assert validate_judge_sidecar(result) == []
    require_judge_sidecar(result)


def test_record_mode_draw_writes_a_sidecar_next_to_the_result(
    tmp_path, monkeypatch, capsys
):
    judged_settings(monkeypatch)
    results = tmp_path / "results"
    results.mkdir()
    recording = tmp_path / "rec.jsonl"
    recording.write_text("record\n", encoding="utf-8")
    result = write_result(results / "draw.json")
    monkeypatch.setattr(settings, "record_path", str(recording))
    args = argparse.Namespace(mode="record", require_judge_sidecar=False)

    run_evals.finalize_judge_sidecar(args, result, [graded_row()], "draw")

    assert os.path.exists(str(result)[:-5] + ".judge.json")
    assert f"wrote {str(result)[:-5]}.judge.json" in capsys.readouterr().out
    assert validate_judge_sidecar(result) == []
    # Judged gate passes on a valid sidecar...
    args_gate = argparse.Namespace(mode="record", require_judge_sidecar=True)
    run_evals.finalize_judge_sidecar(args_gate, result, [graded_row()], "draw")
    # ...and exits non-zero when the judged draw carries errored verdicts.
    with pytest.raises(SystemExit) as excinfo:
        run_evals.finalize_judge_sidecar(
            args_gate, result,
            [graded_row(), graded_row("CASE-2", error="ClientError: boom")],
            "draw",
        )
    assert excinfo.value.code not in (0, None)


# --- Fail-closed validator ---------------------------------------------------

def test_missing_sidecar_fails_closed_only_in_judged_mode(tmp_path):
    result = write_result(tmp_path / "draw.json")

    problems = validate_judge_sidecar(result)
    assert problems and "missing judge sidecar" in problems[0]
    assert str(tmp_path / "draw.judge.json") in problems[0]
    with pytest.raises(SystemExit) as excinfo:
        require_judge_sidecar(result)
    assert excinfo.value.code not in (0, None)  # non-zero, never a silent score


def test_parent_hash_mismatch_fails_closed(tmp_path):
    result = write_result(tmp_path / "draw.json")
    write_judge_sidecar(result, draw_id="d1", mode="record", rows=[graded_row()])

    write_result(result, body='{"schema": "v2-assertions", "tampered": true}')

    problems = validate_judge_sidecar(result)
    assert any("sha256 mismatch against parent result file" in p for p in problems)
    with pytest.raises(SystemExit):
        require_judge_sidecar(result)


def test_recording_hash_mismatch_and_missing_recording_fail_closed(tmp_path):
    result = write_result(tmp_path / "draw.json")
    recording = tmp_path / "rec.jsonl"
    recording.write_text("record\n", encoding="utf-8")
    write_judge_sidecar(
        result, draw_id="d1", mode="record",
        rows=[graded_row()], recording_path=str(recording),
    )

    # Tamper with the recording after the sidecar pinned its hash.
    recording.write_text("tampered\n", encoding="utf-8")
    problems = validate_judge_sidecar(result)
    assert any("sha256 mismatch against recording" in p for p in problems)
    with pytest.raises(SystemExit):
        require_judge_sidecar(result)

    # A sidecar naming a recording that no longer exists also fails closed.
    recording.unlink()
    assert any("recording file" in p and "not found" in p
               for p in validate_judge_sidecar(result))


def test_schema_invalid_sidecars_fail_closed(tmp_path):
    result = write_result(tmp_path / "draw.json")
    path = str(result)[:-5] + ".judge.json"

    # Not JSON at all.
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("{not json")
    assert validate_judge_sidecar(result)
    with pytest.raises(SystemExit):
        require_judge_sidecar(result)

    # Valid JSON, wrong shape: missing keys, bad types, and a leaked API key.
    with open(path, "w", encoding="utf-8") as handle:
        json.dump({"schema": "other", "judge_api_key": "sk-leak", "verdicts": {}}, handle)
    problems = validate_judge_sidecar(result)
    assert any("never carry a judge API key" in p for p in problems)
    assert any("unknown schema" in p for p in problems)
    assert any("missing required key 'parent_result_sha256'" in p for p in problems)
    assert any("'verdicts' must be a list" in p for p in problems)
    with pytest.raises(SystemExit):
        require_judge_sidecar(result)


def test_incomplete_and_errored_verdicts_fail_closed(tmp_path, monkeypatch):
    judged_settings(monkeypatch)
    result = write_result(tmp_path / "draw.json")

    rows = [
        graded_row("CASE-1"),
        graded_row("CASE-2", error="ClientError: boom"),
    ]
    write_judge_sidecar(result, draw_id="d1", mode="record", rows=rows)
    problems = validate_judge_sidecar(result)
    assert any("errored verdict for case 'CASE-2'" in p for p in problems)
    assert any("no per-assertion verdicts" in p for p in problems)
    with pytest.raises(SystemExit):
        require_judge_sidecar(result)

    # A judged draw whose verdicts never arrived at all is incomplete too.
    write_judge_sidecar(result, draw_id="d1", mode="record", rows=[])
    problems = validate_judge_sidecar(result)
    assert any("no per-case verdicts were recorded" in p for p in problems)
    with pytest.raises(SystemExit):
        require_judge_sidecar(result)


def test_sha256_file_matches_a_direct_digest(tmp_path):
    blob = tmp_path / "big.bin"
    payload = os.urandom(300_000)  # spans several 64 KiB streaming chunks
    blob.write_bytes(payload)
    assert sha256_file(blob) == hashlib.sha256(payload).hexdigest()


# --- End-to-end: judge-off is unaffected, judged mode refuses ----------------

@pytest.fixture()
def offline_run(tmp_path, monkeypatch):
    """A tiny rules-only holdout: tmp dataset, tmp case db, tmp results dir."""
    results = tmp_path / "results"
    results.mkdir()
    monkeypatch.setattr(run_evals, "RESULTS_DIR", str(results))
    case_id = "CASE-JSC"
    make_db(str(tmp_path / case_id / "triage.db"))
    dataset = tmp_path / "dataset.json"
    dataset.write_text(json.dumps(
        [{"id": case_id, "target_identifier": "9.9.9.9", "expected_decision": "IGNORE"}]),
        encoding="utf-8")
    return results, str(dataset), str(tmp_path)


def test_judge_off_run_scores_without_any_sidecar(offline_run):
    results, dataset, cases_root = offline_run

    exit_code = eval_main([
        "--mode", "replay", "--rules-only", "--no-build",
        "--dataset", dataset, "--cases-dir", cases_root, "--label", "joff",
    ])

    assert exit_code == 0
    assert (results / "joff.json").exists()
    # No sidecar written: judge-off scoring behaves exactly as today.
    assert not any(name.endswith(".judge.json") for name in os.listdir(results))


def test_judged_replay_refuses_to_score_without_a_sidecar(offline_run):
    results, dataset, cases_root = offline_run

    with pytest.raises(SystemExit) as excinfo:
        eval_main([
            "--mode", "replay", "--rules-only", "--no-build",
            "--require-judge-sidecar",
            "--dataset", dataset, "--cases-dir", cases_root, "--label", "joff",
        ])

    assert excinfo.value.code not in (0, None)
    assert "refusing to score" in str(excinfo.value)
    # Nothing was scored or written: the gate fires before scoring.
    assert not (results / "joff.json").exists()


def test_judged_replay_scores_once_a_valid_sidecar_covers_the_result(
    offline_run, monkeypatch
):
    results, dataset, cases_root = offline_run
    result = write_result(results / "joff.json")
    write_judge_sidecar(result, draw_id="joff", mode="live")

    exit_code = eval_main([
        "--mode", "replay", "--rules-only", "--no-build",
        "--require-judge-sidecar",
        "--dataset", dataset, "--cases-dir", cases_root, "--label", "joff",
    ])

    assert exit_code == 0


def test_v1_style_sidecar_without_assertions_is_refused_in_judged_mode(
    offline_run, monkeypatch
):
    """Lock test for the judged gate's completeness semantics: a v1-style
    sidecar (absence_ok=null, no per-assertion verdicts) is schema-valid and
    hash-correct, but the case was never graded -- --require-judge-sidecar
    refuses to score it, while the default judge-off path still scores the
    same draw unchanged."""
    judged_settings(monkeypatch)
    results, dataset, cases_root = offline_run
    result = write_result(results / "joff.json")

    # v1 pattern: the sidecar writer saw a draw whose absence outcome was
    # never graded and carries zero per-assertion verdicts. Everything else
    # (schema, parent hash, judge metadata) is well-formed.
    v1_row = {"id": "CASE-JSC", "absence_ok": None, "error": None, "absence_judge": []}
    write_judge_sidecar(result, draw_id="joff", mode="record", rows=[v1_row])
    with open(str(result)[:-5] + ".judge.json", encoding="utf-8") as handle:
        data = json.load(handle)
    entry = data["verdicts"][0]
    assert data["judge_configured"] is True  # exercised the judged branch
    assert entry["absence_ok"] is None
    assert entry["assertions"] == []

    # The validator's only complaint is incompleteness: absence_ok=null and
    # the empty assertions list are both rejected as "never graded".
    problems = validate_judge_sidecar(result)
    assert any("absence outcome was never graded" in p for p in problems)
    assert any("no per-assertion verdicts" in p for p in problems)
    # No schema/hash problems: the refusal is purely completeness-based.
    assert all("incomplete verdict" in p for p in problems)

    # Judged gate: refuses to score (fires before scoring, like the other
    # judged-replay tests).
    with pytest.raises(SystemExit) as excinfo:
        eval_main([
            "--mode", "replay", "--rules-only", "--no-build",
            "--require-judge-sidecar",
            "--dataset", dataset, "--cases-dir", cases_root, "--label", "joff",
        ])
    assert excinfo.value.code not in (0, None)
    assert "refusing to score" in str(excinfo.value)
    # The gate refused before scoring: the result file still holds the
    # original fake body, not a fresh score.
    with open(result, encoding="utf-8") as handle:
        assert json.load(handle) == {"schema": "v2-assertions"}

    # Same sidecar, default permissive path: judge-off scoring is unaffected
    # and the draw still scores.
    exit_code = eval_main([
        "--mode", "replay", "--rules-only", "--no-build",
        "--dataset", dataset, "--cases-dir", cases_root, "--label", "joff",
    ])
    assert exit_code == 0
    assert (results / "joff.json").exists()
