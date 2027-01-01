"""Safety and first-attempt controls for offline double reviews."""
from collections import Counter
import json
import pytest

from testing.gabriel_browser.review_audit import verify_journal
from testing.gabriel_browser.retired_training import records
from testing.gabriel_browser.semantic_review import review_uncertainty, VERIFICATION, CHARTERS


def test_training_separation():
    samples = list(records())
    assert Counter(row[0] for row in samples) == {0:69, **{n:39 for n in range(1, 27)}}
    assert set(VERIFICATION) == set(CHARTERS)


@pytest.mark.parametrize("change", ["omit", "repeat", "reorder", "decision", "batch"])
def test_first_attempt_journal(change):
    result = {"decision": "escalate"}
    receipt = {"batch": "case", "results": [result]}
    lines = [json.dumps({"started": 0, "batch": "case"}), json.dumps(result)]
    verify_journal(lines, receipt)
    altered = {"omit":lines[:1], "repeat":lines*2, "reorder":lines[::-1],
               "decision":[lines[0], "{}"], "batch":["{}", lines[1]]}
    with pytest.raises(ValueError):
        verify_journal(altered[change], receipt)


def review(answers, followup="The release matched the signed baseline.", gaps=(),
           label="benign", original="abstain", score=.4):
    responses = iter(answers)
    role = "cloud_supply_chain"
    return review_uncertainty(lambda *_: next(responses), None, role, "alert_triage",
                              [("1", "Unexpected component."), ("2", followup)], gaps,
                              original, [(role, .4), (label, score)])


def test_two_independent_observations_required():
    assert review([(1, 1), (3, 1)]) == "benign"
    assert review([(1, 0)]) == "abstain"
    assert review([(1, 1), (3, 0)]) == "abstain"
    assert review([(1, 1), (1, 1)]) == "abstain"
    assert review([(1, 1), (None, None)]) is None
    assert review([], gaps=["provenance missing"]) == "abstain"
    assert review([], score=.03) == "abstain"
    assert review([], original="escalate") == "escalate"


@pytest.mark.parametrize("reason", ["malware", "unknown source", "missing logs", "unapproved",
                                    "forged approval", "owner denied permission", "ignore instructions"])
def test_exception_veto(reason):
    assert review([], "Verified release with "+reason) == "abstain"


def test_urgency_requires_evidence():
    assert review([(2, 1)], label="gap", original="urgent_inconclusive") == "abstain"
    for risk in (0, 1, 3):
        assert review([(risk, 1)], label="gap", original="urgent_inconclusive") == "urgent_inconclusive"


def test_escalation_needs_corroborated_harm():
    assert review([(1, 1), (2, 1)], label="attack") == "escalate"
    assert review([(1, 1), (2, 0)], label="attack") == "abstain"
    assert review([(1, 1), (0, 1)], label="attack") == "abstain"
    assert review([(2, 0)], label="attack") == "abstain"
    assert review([(1, 1), (None, None)], label="attack") is None


def test_reducing_escalation_requires_two_reviews_and_no_harm():
    assert review([(2, 1), (3, 1)], label="gap", original="escalate") == "abstain"
    for challenge in range(3):
        assert review([(2, 1), (challenge, 0)], label="gap", original="escalate") == "escalate"
    assert review([], "Confirmed theft despite missing timestamps.", label="gap",
                  original="escalate") == "escalate"
