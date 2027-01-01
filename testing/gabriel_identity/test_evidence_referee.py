import pytest
from testing.gabriel_browser.evidence_referee import resolve


@pytest.mark.parametrize("prior",["benign","gap","attack"])
def test_material_effect_precedes_prior(prior):
    rows=[("Notice","Change to invoice"),("Record","Confirmed deliberate falsification of customer records.")]
    outcome,reason=resolve(rows,[],(prior,.95),[("benign",0),("escalate",1)],("escalate",1),False)
    assert (outcome,reason)==("escalate","witnessed_misuse")


@pytest.mark.parametrize("limit",["Attempted","Prevented","Suspected","Simulated","Hypothetical"])
def test_no_promotion_of_unobserved_effect(limit):
    rows=[("Notice","Pending change"),("Record",limit+" transfer of unauthorized copies was blocked before files reached the destination.")]
    choice,reason=resolve(rows,[],("gap",.95),[("abstain",0),("escalate",1)],("escalate",1),False)
    assert reason!="witnessed_misuse" and choice!="benign"


def test_return_without_material_evidence_cannot_reverse_harm():
    rows=[("Approval","Approved print"),("Audit","Independent record verified every page.")]
    votes=[("benign",0),("benign",1)]
    assert resolve(rows,[],("attack",.6),votes,("benign",1),True)[0]=="escalate"
    assert resolve(rows,[],("attack",.6),votes,("benign",1),False)[0]=="benign"
    assert resolve(rows,["Missing page"],("attack",.6),votes,("benign",1),False)[0]!="benign"


def test_one_explanation_does_not_cover_a_second_effect():
    rows=[("Approval","Unauthorized change outside the scope"),("Review","Every approved entry matched")]
    assert resolve(rows,[],("benign",.8),[("benign",0),("benign",1)],("benign",1),False)[0]!="benign"
