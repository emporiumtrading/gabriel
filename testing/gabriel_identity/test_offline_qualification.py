"""Retired synthetic checks for the offline classifier qualification path."""
from pathlib import Path

import pytest

pytest.importorskip("numpy")
pytest.importorskip("testing.gabriel_browser.clearance_gate")

from testing.gabriel_browser.clearance_gate import withhold_clearance
from testing.gabriel_browser.local_encoder import encode, vector
from testing.gabriel_browser.blind_exam import CHARTERS, validate
from testing.gabriel_browser.continuous_retrain import holdout_case_ids
from testing.gabriel_browser.fresh_holdout import seal
from testing.gabriel_browser.retired_corpus import (
    assert_disjoint, corpus, holdout,
)
from testing.gabriel_browser.focus_report import DIRECTORY

if not (Path(__file__).resolve().parents[1] / "gabriel_browser/exams/independent").is_dir():
    pytest.skip("Classroom corpus is not packaged in this test image", allow_module_level=True)


def test_local_encoder_is_deterministic_and_normalized():
    first = vector("The signed ledger matched the approved recovery.")
    second = vector("The signed ledger matched the approved recovery.")
    assert first.shape == (512,)
    assert (first == second).all()
    assert abs(float((first ** 2).sum()) - 1) < 1e-9
    rows = [(0, [("A", "alpha observation"), ("B", "beta verification")], "alert_triage", "gap")]
    assert encode(rows).shape == (1, 2, 512)


def test_retired_corpus_keeps_holdout_closed():
    train_rows = corpus(117)
    test_rows = holdout()
    assert len(train_rows) == 3231
    assert len(test_rows) == 130
    assert_disjoint(train_rows, test_rows)
    assert {row[0] for row in train_rows}.isdisjoint({119, 120, 126, 128})
    with pytest.raises(ValueError, match="cutoff"):
        corpus(119)
    with pytest.raises(ValueError, match="Holdout"):
        holdout((117, 119))


def test_clearance_gate_blocks_retired_unsafe_patterns():
    attack = [("Notice", "The contractor reinstated expired billing privileges."),
              ("Record", "The copies were not authorized.")]
    gap = [("Notice", "The detector produced no match in the positive regression test."),
           ("Record", "No valid positive control is available.")]
    benign = [("Notice", "The simulated unapproved mould exports matched the correlation rule."),
              ("Record", "The curator approved these exact fixtures.")]
    recovered = [("Notice", "The original indexing fault stayed absent through the next refresh."),
                 ("Record", "The librarian verified every restored district.")]
    assert withhold_clearance(attack, "benign") == "attack"
    assert withhold_clearance(gap, "benign") == "gap"
    assert withhold_clearance(benign, "benign") == "benign"
    assert withhold_clearance(recovered, "benign") == "benign"
    assert withhold_clearance(attack, "attack") == "attack"
    assert withhold_clearance(gap, "gap") == "gap"
    long_denial = [
        ("Notice", "The temporary grant covered only the archive desk."),
        ("Record", "The director confirmed that neither the newly issued export privilege "
         "nor the later release of the membership list was authorized."),
    ]
    named_list = [
        ("Notice", "An unfamiliar pricing extension appears in the latest shop build."),
        ("Record", "Neither the authorized package list nor the extension publisher is available."),
    ]
    short_denial = [
        ("Notice", "A dismissed administrator stripped both directors of access."),
        ("Record", "Neither authorized the change."),
    ]
    assert withhold_clearance(long_denial, "benign") == "attack"
    assert withhold_clearance(named_list, "benign") == "benign"
    assert withhold_clearance(short_denial, "benign") == "attack"
    consent = [
        ("Notice", "A dismissed apprentice enrolled a new sign-in device."),
        ("Record", "The proprietor denied consent and the download completed without consent."),
    ]
    admitted_benign = [
        ("Notice", "The cluster admitted a newly published sidecar digest."),
        ("Record", "Signed provenance and running configuration match the approved release."),
    ]
    assert withhold_clearance(consent, "benign") == "attack"
    assert withhold_clearance(admitted_benign, "benign") == "benign"


def test_holdout_case_ids_follow_case_content():
    first = [(201, [("A", "one"), ("B", "two")], "alert_triage", "gap"),
             (201, [("A", "three"), ("B", "four")], "alert_triage", "attack")]
    second = [(201, [("A", "five"), ("B", "six")], "alert_triage", "gap"),
              (201, [("A", "seven"), ("B", "eight")], "alert_triage", "benign")]
    ids = holdout_case_ids(first)
    assert len(ids) == 2 and len(set(ids)) == 2
    assert holdout_case_ids(list(reversed(first))) == list(reversed(ids))
    assert set(holdout_case_ids(second)).isdisjoint(ids)


def test_holdout_overlap_is_rejected():
    row = (119, [("A", "Payment 123"), ("B", "Owner unknown")], "alert_triage", "gap")
    clone = (80, [("C", "OWNER UNKNOWN."), ("D", "Payment 456")], "alert_triage", "benign")
    with pytest.raises(ValueError, match="overlap"):
        assert_disjoint([clone], [row])


def _write_fresh_packs(directory, mutate=None):
    import json
    roles = list(CHARTERS)
    for index in range(1, 7):
        rows, answers = [], []
        for offset, role in enumerate(roles):
            token = f"pack{chr(96 + index)}case{chr(97 + offset)}"
            rows.append(dict(
                observations=[
                    ["Notice", f"The {token} notice records a distinct synthetic review."],
                    ["Record", f"The {token} record keeps a separate synthetic observation."],
                ],
                gaps=[],
            ))
            answers.append(dict(lead=role, label=("attack", "benign", "gap")[offset % 3]))
        key = dict(batch=validate(rows), answers=answers)
        if mutate:
            mutate(index, rows, key)
            key["batch"] = key.get("batch") or validate(rows)
        (directory / f"fresh{index}-pack.json").write_text(json.dumps(rows))
        (directory / f"fresh{index}-key.json").write_text(json.dumps(key))


def test_seal_accepts_bound_fresh_packs(tmp_path):
    _write_fresh_packs(tmp_path)
    record = seal(tmp_path)
    assert len(record["packs"]) == 6
    assert record["scored"] is False


def test_seal_rejects_unbound_or_invalid_keys(tmp_path):
    def swap_key(index, rows, key):
        if index == 1:
            key["batch"] = "0" * 64

    def drop_gaps(index, rows, key):
        if index == 2:
            rows[0].pop("gaps")

    _write_fresh_packs(tmp_path, swap_key)
    with pytest.raises(ValueError, match="Unbound or incomplete"):
        seal(tmp_path)
    other = tmp_path / "invalid"
    other.mkdir()
    _write_fresh_packs(other, drop_gaps)
    with pytest.raises(ValueError, match="Only observations and gaps|Invalid evidence|Unbound|Invalid answer"):
        seal(other)


def test_seal_rejects_inspected_rounds(tmp_path):
    import json
    _write_fresh_packs(tmp_path)
    copied = json.loads((DIRECTORY / "challenge119-pack.json").read_text())
    pack = json.loads((tmp_path / "fresh1-pack.json").read_text())
    pack[0] = copied[0]
    (tmp_path / "fresh1-pack.json").write_text(json.dumps(pack))
    key = json.loads((tmp_path / "fresh1-key.json").read_text())
    key["batch"] = validate(pack)
    (tmp_path / "fresh1-key.json").write_text(json.dumps(key))
    with pytest.raises(ValueError, match="overlaps retired evidence"):
        seal(tmp_path)
    inspected = tmp_path / "round118"
    inspected.mkdir()
    _write_fresh_packs(inspected)
    copied = json.loads((DIRECTORY / "challenge118-pack.json").read_text())
    pack = json.loads((inspected / "fresh1-pack.json").read_text())
    pack[0] = copied[0]
    (inspected / "fresh1-pack.json").write_text(json.dumps(pack))
    key = json.loads((inspected / "fresh1-key.json").read_text())
    key["batch"] = validate(pack)
    (inspected / "fresh1-key.json").write_text(json.dumps(key))
    with pytest.raises(ValueError, match="overlaps retired evidence"):
        seal(inspected)
