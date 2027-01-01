from unittest.mock import patch
import pytest
from testing.gabriel_browser import material_effect as review


CHANGE = "The ledger recorded the valley leases as withdrawn for both ranches."
OWNER = "Our staff authorized no withdrawals. Both ranches reported they could not complete valley shipments."


def test_independent_observations_can_establish_harm_despite_votes():
    with patch.object(review.previous, "resolve", return_value=("abstain","missing_evidence")):
        def decision(rows, gaps=()):
            return review.resolve("incident_scoping",rows,gaps,("gap",.5),
                                  [("benign",0),("benign",1)],("abstain",1),False)[0]
        rows = [("Ledger",CHANGE),("Ranch office",OWNER)]
        assert decision(rows) == decision(rows[::-1]) == "escalate"
        assert decision(rows,["owner"]) == "abstain"
        assert decision([rows[0],(" ledger ",OWNER)]) == "abstain"


@pytest.mark.parametrize("old,new",[
    ("authorized no","authorized all"), ("could not complete","completed"),
    ("reported","might have reported"), ("valley shipments","unrelated orders"),
])
def test_documented_impact_required(old,new):
    assert not review.observed_impact(CHANGE,OWNER.replace(old,new))
