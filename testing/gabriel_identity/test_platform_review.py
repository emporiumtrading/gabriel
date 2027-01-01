from unittest.mock import patch

import pytest

from gabriel.identity.page_context import section
from testing.gabriel_browser import platform_review as policy


def test_opaque_view_is_a_whole_path():
    origin = "https://console.invalid"
    path = "/views/v123abc98"
    assert section(origin, origin + path)
    for suffix in ("?token=x", "#delete", "/edit", "/history", "/../details", "%2f", "/"):
        assert not section(origin, origin + path + suffix)
    for prefix in ("https://other.invalid", "http://console.invalid", origin+"/admin"):
        assert not section(origin, prefix + path)
    for value in ("delete", "v1", "v" + "d"*25, "vdeadbeefpay"):
        assert not section(origin, origin + "/views/" + value)


@pytest.mark.parametrize("extra,gaps,harm,expected", [
    ("", [], False, "benign"),
    (" but the other gateway failed", [], False, "abstain"),
    ("", ["missing log"], False, "abstain"),
    ("", [], True, "abstain"),
])
def test_maintenance_requires_independent_proof(extra, gaps, harm, expected):
    rows = [("Plan", "Approved isolation of standby after switching traffic."),
            ("Record", "Traffic switched first and only the named standby was isolated within the scheduled window"+extra)]
    with patch.object(policy.recipient_review, "resolve", return_value=("abstain","open_question")):
        result = policy.resolve("response_remediation", rows, gaps, ("gap",.1),
                                [("benign",0)]*2, ("benign",1), harm)
        assert result[0] == expected


def test_preserve_displaced_reviewer():
    rows = [("Helpdesk","A screenshot was submitted."), ("Inventory","Original missing.")]
    pair = ("alert_triage","incident_scoping")
    with patch.object(policy.recipient_review, "route", return_value=pair):
        assert policy.route(pair, (("alert_triage",.1),None), rows) == ("dfir_evidence","alert_triage")
        assert policy.route(pair, (("alert_triage",.9),None), rows) == pair


def test_high_confidence_exposure_is_not_displaced_by_a_supplier():
    from testing.gabriel_browser import lead_review

    rows = [("Vendor", "A signed package was flagged."), ("Build", "The deployed version is patched.")]
    pair = ("cloud_supply_chain", "exposure_vulnerability")
    with patch.object(policy, "route", return_value=pair):
        assert lead_review.route(pair, (("exposure_vulnerability", .7), None), rows) == pair[::-1]
        assert lead_review.route(pair, (("exposure_vulnerability", .01), None), rows) == pair


@pytest.mark.parametrize("extra,expected", [
    ("", "benign"), (" but access continued", "abstain"),
    (" with additional grants", "abstain"), (" outside the approved scope", "abstain"),
])
def test_expiry_cannot_clear_a_contradiction(extra, expected):
    from testing.gabriel_browser import lead_review

    rows = [("Shift approval", "Temporary access for the shift."),
            ("Grant history", "The grant matched the assignment, expired at shift end and left no active sessions"+extra)]
    with patch.object(policy, "resolve", return_value=("abstain","open_question")):
        args = ("identity_access", rows, [], ("gap",.2), [("benign",1)]*2, ("benign",1))
        assert lead_review.resolve(*args, False)[0] == expected
        assert lead_review.resolve(*args, True)[0] == "abstain"


@pytest.mark.parametrize("prefix,record,expected", [
    ("", "12 changes trace to the daemon. Secondary storage is intact.", True),
    ("Exercise. ", "12 changes trace to the daemon.", False),
    ("", "112 changes trace to the daemon.", False),
    ("", "12 changes trace to a printer.", False),
    ("", "12 changes trace to the daemon. The report was retracted.", False),
    ("", "The daemon made no changes.", False),
])
def test_distinguish_local_damage_from_wider_scope(prefix, record, expected):
    from testing.gabriel_browser import bounded_loss

    rows = [("Activity", prefix+"The daemon overwrote 12 files with a ransom note."), ("Audit", record)]
    assert bounded_loss.corroborated_damage(rows) is expected
    with patch.object(bounded_loss.lead_review, "resolve", return_value=("abstain","open_question")):
        args = ("incident_scoping", rows, [], ("benign", .3), [("escalate",0), ("benign",1)])
        assert (bounded_loss.resolve(*args, ("escalate",0), False)[0] == "escalate") is expected
        assert bounded_loss.resolve(*args, ("abstain",1), False)[0] == "abstain"
