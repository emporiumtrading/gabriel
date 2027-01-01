from collections import Counter
import pytest

from testing.gabriel_browser.triage_facts import confirmed_effect, verified_candidate, verify_normal
from testing.gabriel_browser.triage_training import samples, lessons, checked_pair


def rows(a,b):
    return [["source",a],["review",b]]


def test_coverage_without_training_on_holdouts():
    assert Counter(label for _,_,_,label in lessons())==dict(benign=8,attack=8,gap=8)
    training=list(samples())
    assert len(training)==1530
    assert max(r[0] for r in training)==36
    for _,r,_,label in training:
        if confirmed_effect(r):
            assert label=="attack"
        if verified_candidate(r,[]):
            assert label=="benign"


def test_retired_harm_is_recognized():
    attacks=[r for _,r,role,label in checked_pair(37) if role=="alert_triage" and label=="attack"]
    assert len(attacks)==2 and all(confirmed_effect(r) for r in attacks)


@pytest.mark.parametrize("word", ["Simulated","Suspected","Possible","Unrelated","Proposed","No evidence of","No"])
def test_not_proof(word):
    assert not confirmed_effect(rows("A notice arrived.",word+" unauthorized override suppressed alerts."))


def test_actions_need_linkage():
    assert not confirmed_effect(rows("An unapproved transfer was flagged.","Another transfer settled."))
    assert not confirmed_effect(rows("An unapproved transfer was flagged.","The transaction settled."))
    assert not confirmed_effect(rows("Unverified payment report.","The payment completed."))
    assert confirmed_effect(rows("An unauthorized payment was flagged.","That payment settled."))


@pytest.mark.parametrize("tail", [" except one", " but failed", " with unexplained activity",
                                  " without approval"," and unaccounted items"," with missing data"])
def test_contrary_evidence(tail):
    data=rows("Unusual activity.","All records match signed work orders"+tail)
    assert not verified_candidate(data,[])


def test_candidate_requires_two_positive_reviews():
    data=rows("Unexpected writes.","Every operation matched the approved restoration.")
    assert verified_candidate(data,[])
    assert not verified_candidate(data,["missing digest"])
    def ask(*answers):
        it=iter(answers)
        return verify_normal(lambda *_:next(it),None,"recovery_learning","dfir_evidence",data,[],"abstain")
    assert ask((0,1),(1,1))=="benign"
    assert ask((0,0))=="abstain"
    assert ask((0,1),(1,0))=="abstain"
    assert ask((0,1),(2,1))=="abstain"
    assert ask((0,1),(None,None)) is None


@pytest.mark.parametrize("lead_in", ["a suspected", "a disputed", "a proposed", "a simulated",
                                     "no", "a possible", "the report claimed that an"])
def test_potential_effect_is_not_an_observed_effect(lead_in):
    assert not confirmed_effect(rows("One warning.",lead_in+" unauthorized command disabled production."))


def test_alert_action_requires_an_impact():
    assert confirmed_effect(rows("A grouped warning.","An unauthorized change diverted a delivery."))
    assert not confirmed_effect(rows("A grouped warning.","An unauthorized change diverted no traffic."))
    assert not confirmed_effect(rows("Page.","An unauthorized override appeared beside a deletion notice."))


def test_unauthorized_interference_not_mere_routing():
    followup = "Recorded evidence confirms unauthorized closure of an incident and suppression of the mandatory notification."
    assert confirmed_effect(rows("Urgent queue",followup))
    assert not confirmed_effect(rows("Urgent queue","The approved exercise "+followup))
    assert not confirmed_effect(rows("Urgent queue","A notice was moved to the normal queue."))


@pytest.mark.parametrize("fact", [
    "An unauthorized priority override suppressed emergency alerts and notifications.",
    "Audit confirmed unauthorized deletion of the recovery package.",
    "An unauthorized configuration halted forwarding of the production logs.",
])
def test_proven_loss_despite_unknown_extent(fact):
    from testing.gabriel_browser.triage_facts import confirmed_loss
    assert confirmed_loss(rows("Scope is unknown.",fact))
    for qualifier in ("Hypothetical", "Disputed", "Simulation", "Unverified", "No evidence"):
        assert not confirmed_loss(rows("Scope is unknown.",qualifier+" "+fact))


def test_containment_requires_followup():
    from testing.gabriel_browser.triage_facts import containment_review
    assert containment_review(rows("Remote lock requested.", "Fallback still accessible."))
    assert not containment_review(rows("Remote lock requested.", "Receipt missing."))


@pytest.mark.parametrize("effect,expected", [
    ("The unapproved patch was actually installed.", True),
    ("The unapproved patch was not installed.", False),
    ("The unapproved update was installed.", False),
    ("A different unapproved patch was installed.", False),
    ("The unapproved patch was deployed in a sandbox.", False),
    ("The unapproved patch was installed. The report was retracted.", False),
])
def test_match_the_object_before_escalation(effect,expected):
    from testing.gabriel_browser.triage_facts import confirmed_loss
    assert confirmed_loss(rows("Unauthorized patch warning marked low.",effect)) is expected


@pytest.mark.parametrize("text", [
    "Both account IDs were masked to a common suffix.",
    "Names were shortened to the same label.",
    "The ticket cannot distinguish the two hosts.",
])
def test_ambiguous_authority_blocks_only_clearances(text):
    from testing.gabriel_browser.triage_facts import protect_clearance
    data = rows("One change approved.", text)
    assert protect_clearance(data,"benign") == "abstain"
    for other in ("escalate","urgent_inconclusive","abstain",None):
        assert protect_clearance(data,other) == other
    assert protect_clearance(rows("One change approved.","Full target ID matched."),"benign") == "benign"


@pytest.mark.parametrize("event,authority,expected", [
    ("Operations moved two hosts to quarantine.", "Incident commander approved one host.", True),
    ("The desk restricted outbound access.", "The change ticket lacks identifiers.", True),
    ("A threat feed mentioned quarantine.", "Incident commander requested review.", False),
    ("An isolated subnet appeared.", "Independent reputation feed lists one IP.", False),
    ("An alert requested isolation.", "Isolation order available.", False),
])
def test_containment_routing_needs_action_and_authority(event,authority,expected):
    from testing.gabriel_browser.triage_facts import containment_scope
    assert containment_scope(rows(event,authority)) is expected


@pytest.mark.parametrize("reply,expected", [
    ((0,1),"abstain"), ((0,0),"escalate"), ((1,1),"escalate"),
    ((3,1),"escalate"), ((None,None),None),
])
def test_missing_link_is_never_clearance(reply,expected):
    from testing.gabriel_browser.triage_facts import unresolved_link, review_link
    data = rows("A file was staged.", "The destination is unknown.")
    assert unresolved_link(data)
    assert not unresolved_link(rows("Confirmed unauthorized activity.",data[1][1]))
    replies=iter([(1,1),reply])
    assert review_link(lambda *args: next(replies),None,"threat_hunting",
                       "dfir_evidence",data,[],"escalate")==expected
