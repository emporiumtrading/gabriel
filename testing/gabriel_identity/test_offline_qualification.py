"""Retired synthetic checks for the offline classifier qualification path."""
import pytest

from testing.gabriel_browser.clearance_gate import withhold_clearance
from testing.gabriel_browser.local_encoder import encode, vector
from testing.gabriel_browser.retired_corpus import (
    assert_disjoint, corpus, holdout,
)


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


def test_holdout_overlap_is_rejected():
    row = (119, [("A", "Payment 123"), ("B", "Owner unknown")], "alert_triage", "gap")
    clone = (80, [("C", "OWNER UNKNOWN."), ("D", "Payment 456")], "alert_triage", "benign")
    with pytest.raises(ValueError, match="overlap"):
        assert_disjoint([clone], [row])
