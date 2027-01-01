"""Independent source verification for offline indicator reviews."""
from collections import Counter
import pytest

from testing.gabriel_browser.semantic_review import context_check, intelligence_lessons
from testing.gabriel_browser.scope_candidate import practice


def test_practice_boundary():
    retired = list(practice())
    assert len(retired) == 840
    assert {n for n, *_ in retired} == set(range(21))
    assert Counter(label for _, _, _, label in intelligence_lessons()) == {
        "benign": 3, "attack": 3, "gap": 3,
    }


def evaluate(label, original, checks, gaps=()):
    lead = "threat_intelligence"
    rows = next(rows for _, rows, _, outcome in intelligence_lessons() if outcome == label)
    answers = iter(checks)
    return context_check(lambda *_: next(answers), None, lead, "incident_scoping",
                         rows, gaps, original, [(lead, .31), (label, .22)], (original, original))


@pytest.mark.parametrize("choice", [1, 2, 3])
def test_unresolved_peer_challenge_prevents_new_clearance(choice):
    assert evaluate("benign", "abstain", [(0, 1), (choice, 1)]) == "abstain"


def test_required_confirmation():
    assert evaluate("benign", "abstain", [(0, 1), (0, 1)]) == "benign"
    assert evaluate("benign", "abstain", [(0, 0)]) == "abstain"
    assert evaluate("benign", "abstain", [(0, 1)], ["missing period"]) == "abstain"


def test_abuse_overrides_prior_retraction():
    assert evaluate("attack", "benign", [(1, 1)]) == "escalate"


def test_unresolved_linkage():
    assert evaluate("gap", "benign", [(2, 1)]) == "abstain"


def test_review_outage():
    assert evaluate("benign", "abstain", [(None, None)]) is None
    assert evaluate("benign", "abstain", [(0, 1), (None, None)]) is None


def test_original_clearance_cannot_survive_failed_peer_confirmation():
    assert evaluate("benign", "benign", [(0, 1), (2, 1)]) == "abstain"
    assert evaluate("benign", "benign", [(0, 1)], ["unknown tenant"]) == "abstain"
