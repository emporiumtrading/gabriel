from unittest.mock import patch

import pytest

from testing.gabriel_browser import verified_expiry as check


ORDER = "Owner approved Tali for viewer access to Delta register from 09:30 to noon on 4 May."
AUDIT = "Tali received only the Delta register reader grant at 09:30 on 4 May. The grant expired at 12:00 as planned."


def test_expiry_is_different_from_lost_evidence():
    assert check.verified(ORDER, AUDIT)
    assert not check.verified(ORDER, AUDIT.replace("grant expired", "archive expired"))


@pytest.mark.parametrize("old,new", [
    ("Tali", "Kai"), ("09:30","08:30"), ("12:00","12:01"), ("May", "June"),
    ("Delta","East"), ("only","also"), ("reader","editor"),
    ("grant expired", "grant never expired"), ("planned.", "planned. Still active."),
])
def test_mismatch_or_contradiction(old, new):
    assert not check.verified(ORDER, AUDIT.replace(old,new))


def test_recovery_needs_verified_follow_up():
    rows = [("Service","Approved rebuild reconciled every booking with a trusted backup. Full match."),
            ("Audit","Two subsequent journeys completed without another issue. Staff verified both and marked the runbook successful.")]
    with patch.object(check.previous, "resolve", return_value=("abstain", "open_question")):
        def decide(harm=False):
            return check.resolve("recovery_learning", rows, [], ("benign",1),
                                 [("benign",0)]*2, ("benign",0), harm)[0]
        assert decide() == "benign"
        assert decide(True) == "abstain"
        rows[1] = ("Audit", rows[1][1] + " Later loss confirmed.")
        assert decide() == "abstain"
