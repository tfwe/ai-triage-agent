"""Fail-fast contract for missing case databases, and the default cases root.

agent.rules._rows() swallows FileNotFoundError and returns [], so a missing
triage.db used to score as a silent IGNORE draw. eval.run_evals must instead
refuse to score, naming the missing path.
"""
from __future__ import annotations

import pytest
from conftest import make_db

from eval.corpus_build import CASES_ROOT
from eval.run_evals import (
    PUBLIC_CASES_ROOT,
    case_db,
    require_case_databases,
    run_suite,
)


def test_default_cases_root_is_the_public_holdout_corpus():
    assert PUBLIC_CASES_ROOT == "data/public/cases"
    assert case_db("BOTIOT-192-168-100-3") == "data/public/cases/BOTIOT-192-168-100-3/triage.db"
    # --cases-dir stays the explicit override for the synthetic corpus root.
    assert case_db("CASE-001-WEB-DMZ", CASES_ROOT) == "data/cases/CASE-001-WEB-DMZ/triage.db"


def test_missing_triage_db_fails_fast_naming_the_path(tmp_path):
    cases_root = tmp_path / "cases"
    (cases_root / "CASE-X").mkdir(parents=True)  # case dir present, triage.db absent
    dataset = [{"id": "CASE-X", "expected_decision": "IGNORE"}]

    with pytest.raises(SystemExit) as excinfo:
        require_case_databases(dataset, None, cases_root=str(cases_root))

    message = str(excinfo.value)
    assert str(cases_root / "CASE-X" / "triage.db") in message
    # Non-zero exit: SystemExit with a message exits 1, never 0.
    assert excinfo.value.code not in (0, None)


def test_missing_case_dir_fails_fast_before_any_case_is_scored(tmp_path):
    cases_root = tmp_path / "cases"  # root exists, the case directory does not
    cases_root.mkdir()
    dataset = [{"id": "GHOST-CASE", "expected_decision": "IGNORE"}]

    with pytest.raises(SystemExit) as excinfo:
        run_suite("replay", None, dataset, None, cases_root=str(cases_root))

    assert str(cases_root / "GHOST-CASE" / "triage.db") in str(excinfo.value)
    assert excinfo.value.code not in (0, None)


def test_missing_db_never_scores_as_a_silent_ignore(tmp_path):
    db = make_db(str(tmp_path / "triage.db"))
    dataset = [
        {"id": "CASE-X", "target_identifier": "9.9.9.9", "expected_decision": "IGNORE"}
    ]

    # Without the case database the run must abort...
    with pytest.raises(SystemExit):
        run_suite("replay", None, dataset, None, cases_root=str(tmp_path / "cases"))

    # ...while the same case scores normally against a real database.
    outcome = run_suite("replay", None, dataset, db, cases_root=str(tmp_path / "cases"))
    assert outcome["rules"]["rows"][0]["decision"] == "IGNORE"


def test_combined_db_override_skips_the_per_case_check(tmp_path):
    require_case_databases(
        [{"id": "ANY-CASE"}], str(tmp_path / "combined.db"), cases_root=str(tmp_path)
    )
