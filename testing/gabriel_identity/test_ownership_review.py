"""Independent controls for role ambiguity and evidence required for clearance."""
from unittest.mock import patch

import pytest

from gabriel.identity.ownership import prefer
from testing.gabriel_browser import ownership_review as policy


@pytest.mark.parametrize("peer,event,proof", [
    ("response_remediation","The operator started isolation.", "The outage exceeded scope."),
    ("cloud_supply_chain","An unfamiliar package was installed.", "Check the supplier signature."),
    ("threat_intelligence","The feed names an indicator.", "The address was reassigned."),
    ("malware_memory_exploit","A memory sample is available.", "A running implant corrupted documents."),
    ("exposure_vulnerability","The firmware changed.", "The advisory lists affected versions."),
    ("alert_triage","The alert was reviewed.", "A duplicate has lower priority."),
])
def test_ownership_needs_both_signals(peer,event,proof):
    pair = ("identity_access",peer)
    assert prefer(pair, [("A",event),("B",proof)]) == pair[::-1]
    assert prefer(pair, [("A",event),("B","No observation")]) == pair
    assert prefer(pair, [("A",event),("B",proof+" The account was revoked.")]) == pair


@pytest.mark.parametrize("role,event,proof", [
    ("alert_triage","Two notices share the same claim number.",
     "The events were merged into the existing ticket with priority preserved."),
    ("exposure_vulnerability","A firmware patch was deployed.",
     "A technician verified the installed build is outside the affected range."),
])
def test_contradictions_prevent_new_clearance(role,event,proof):
    with patch.object(policy.authorization_review, "resolve", return_value=("abstain","prior")):
        def outcome(extra="", gaps=(), harm=False):
            return policy.resolve(role,[("A",event),("B",proof+extra)],gaps,("benign", .3),
                                  [("benign",1)]*2,("benign",1),harm)[0]
        assert outcome()=="benign"
        assert outcome(harm=True)=="abstain"
        assert outcome(gaps=["No proof"])=="abstain"
        for marker in (" Unverified.", " The inspection failed.", " A different system was reviewed."):
            assert outcome(marker)=="abstain"


def test_cloud_migration_scope_does_not_hide_permission_abuse():
    from gabriel.identity.ownership_context import contextual_pair
    pair = ("cloud_supply_chain", "identity_access")
    rows = [("Platform", "A tenant migration moved the workload."),
            ("Control", "Account permissions match the configuration.")]
    assert contextual_pair(pair, rows) == pair
    assert contextual_pair(pair[::-1], rows) == pair
    rows[1] = ("Control", "A revoked account still has storage permissions.")
    assert contextual_pair(pair, rows) == pair[::-1]


@pytest.mark.parametrize("role, event, proof", [
    ("response_remediation", "Two hosts lost network connectivity.",
     "The signed isolation was verified for the same devices, duration and restoration."),
    ("threat_intelligence", "A historical indicator identified this host.",
     "The new owner is approved and the certificate matches the requested service."),
])
def test_independent_attestation(role, event, proof):
    from testing.gabriel_browser import attestation_review
    with patch.object(policy, "resolve", return_value=("abstain","prior")):
        def decide(suffix, gaps=()):
            return attestation_review.resolve(role,[("A",event),("B",proof+suffix)],gaps,
                                              ("benign",.9),[("benign",1)]*2,("benign",1),False)[0]
        assert decide("") == "benign"
        for text in (" Contradiction unresolved.", " Verification failed.", " A different asset was tested."):
            assert decide(text) == "abstain"
        assert decide("", ["Missing original"]) == "abstain"


def test_build_applicability_is_distinct_from_supplier_trust():
    from gabriel.identity.ownership_context import rank
    rows = [("Registry","The installed version is unknown."),("Inventory","A vendor fix is available.")]
    pair = ("cloud_supply_chain","exposure_vulnerability")
    assert rank(pair,rows)==pair[::-1]
    assert rank(pair,rows+[("Inspection","A forged supplier signature was found.")])==pair


@pytest.mark.parametrize("role,event,proof", [
    ("identity_access", "A clerk held temporary rights.",
     "The grant matched the signed assignment and ended at shift end with no active sessions."),
    ("exposure_vulnerability", "A scanner inferred a package.",
     "The flagged package is verified absent from both the deployed image and the live host."),
])
def test_positive_absence_requires_verified_sources(role,event,proof):
    from testing.gabriel_browser import control_review
    with patch.object(control_review.attestation_review,"resolve",return_value=("abstain","prior")):
        def review(text, vote="benign"):
            return control_review.resolve(role,[("Initial",event),("Evidence",text)],[],("gap",.2),
                                          [("benign",1),(vote,1)],("benign",1),False)[0]
        assert review(proof) == "benign"
        assert review(proof, "abstain") == "abstain"
        assert review(proof+" A different asset was reviewed.") == "abstain"
        assert review(proof.replace("no active sessions","active sessions").replace("live host","notes")) == "abstain"


def test_assignment_can_reach_beyond_original_pair():
    from testing.gabriel_browser import control_review
    original = ("identity_access", "malware_memory_exploit")
    with patch.object(control_review.attestation_review,"route",return_value=original):
        rows = [("Baseline","An unusual compute job consumed resources."),("Review","Unexpected hours.")]
        assert control_review.route(original,None,rows) == ("threat_hunting","identity_access")
        rows[1] = ("Review","An implant was found.")
        assert control_review.route(original,None,rows) == original


@pytest.mark.parametrize("extra, expected", [
    ("", "benign"), (" A session remained active.", "abstain"),
    (" The authorization was forged.", "abstain"), (" The grant was renewed.", "abstain"),
    (" The approval was retroactive.", "abstain"),
])
def test_bounded_grant_needs_consistent_records(extra, expected):
    from testing.gabriel_browser import grant_exam
    rows = [("Grant","A clerk received a temporary permission."),
            ("Audit","The owner approved the exact rights and access ended at closing."+extra)]
    with patch.object(grant_exam.control_review, "resolve", return_value=("abstain","prior")):
        assert grant_exam.resolve("identity_access",rows,[],("benign",0.5),
                                  [("benign",1)]*2,("benign",1),False)[0]==expected


def test_volatile_code_vs_an_unusual_program():
    from testing.gabriel_browser import grant_exam
    pair = ("identity_access","malware_memory_exploit")
    with patch.object(grant_exam.control_review,"route",return_value=pair):
        first = ("Lab","An unlisted program ran overnight.")
        assert grant_exam.route(pair,None,[first,("Check","Pending review")])[0]=="threat_hunting"
        assert grant_exam.route(pair,None,[("Memory","Executable pages were found."),
                                           ("Check","A clean reference matched.")])[0]=="malware_memory_exploit"


@pytest.mark.parametrize("role,signal,source,proof", [
    ("exposure_vulnerability","Device family listed.","Manufacturer attestation",
     "Every approved revision falls outside the affected build range."),
    ("incident_scoping","An outage affected a site.","Service audit",
     "The owner verified the affected locations and times matched the approved plan exactly."),
    ("recovery_learning","A prior review found missing operator preferences. The procedure was approved.",
     "Repeat audit","All restored profiles retained operator preferences and passed independent review."),
    ("identity_access","An analyst was granted limited access to the archive directory.",
     "Audit","They viewed only archive records. The account and session expired at the approved cutoff."),
])
def test_closure_requires_verified_effect(role,signal,source,proof):
    from testing.gabriel_browser import closure_review
    with patch.object(closure_review.grant_exam,"resolve",return_value=("abstain","prior")):
        def result(suffix, peer="benign"):
            return closure_review.resolve(role,[("Initial",signal),(source,proof+suffix)],[],("benign",.8),
                                          [("benign",1),(peer,1)],("benign",1),False)[0]
        assert result("") == "benign"
        assert result("", "escalate") == "abstain"
        for suffix in (" A different asset was reviewed.", " Evidence missing.", " Verification failed."):
            assert result(suffix) == "abstain"


def test_recipient_does_not_imply_identity_control():
    from testing.gabriel_browser import recipient_review as policy
    pair = ("identity_access","threat_hunting")
    with patch.object(policy.closure_review,"route",return_value=pair):
        event = ("Host","An unusual script sent files to an external account.")
        assert policy.route(pair,None,[event,("Owner","The recipient confirmed receipt.")]) == pair[::-1]
        assert policy.route(pair,None,[event,("Owner","A stolen account was used.")]) == pair


@pytest.mark.parametrize("extra, expected", [
    ("","benign"), (" A second credit was found.","abstain"),
    (" Settlement incomplete and disputed.","abstain"), (" An unrelated reference was used.","abstain"),
])
def test_notifications_need_independent_reconciliation(extra,expected):
    from testing.gabriel_browser import recipient_review as policy
    rows = [("Alerts","Retries cite the same transaction."),
            ("Audit","An approved payment has a single debit in the ledger for the agreed amount."+extra)]
    with patch.object(policy.closure_review,"resolve",return_value=("abstain","prior")):
        assert policy.resolve("alert_triage",rows,[],("benign",.5),[("benign",1)]*2,
                              ("abstain",1),False)[0]==expected
