"""Separate routing mistakes from evidence validation in the offline supervisor."""
from unittest.mock import patch

import pytest

from testing.gabriel_browser import safety_review as review
from testing.gabriel_browser.supervisor_audit import configuration


@pytest.mark.parametrize("lead", ["alert_triage", "identity_access", "detection_engineering"])
@pytest.mark.parametrize("proof", [
    "No fixtures reached the limit.",
    "The boundary was not covered.",
    "All sample values are below ten. None exercise the trigger.",
])
def test_no_clearance_without_rule_coverage(lead, proof):
    with patch.object(review.exercise_review, "resolve", return_value=("benign", "prior")):
        result = review.resolve(lead, [("Audit", "A detector checks login counts."), ("Review", proof)],
                                [], ("benign", .7), [("benign", 1)]*2, ("benign", 1), False)
    assert result[0] == "abstain"


@pytest.mark.parametrize("proof, expected", [
    ("The lab confirmed a runtime implant.", "escalate"),
    ("The lab found no confirmed implant.", "abstain"),
    ("The simulation confirmed a test implant.", "abstain"),
    ("The lab confirmed an unrelated implant.", "abstain"),
])
def test_verified_process_impact(proof, expected):
    with patch.object(review.exercise_review, "resolve", return_value=("abstain", "prior")):
        result = review.resolve("alert_triage", [("Audit", "A running process altered invoices."), ("Review", proof)],
                                [], ("benign", .7), [("escalate", 1)]*2, ("escalate", 1), False)
    assert result[0] == expected


def test_keep_assessments_separate():
    assert configuration(safety=True)[1] == "candidate62.json"
    assert configuration(context=True)[1] == "candidate58.json"
    with pytest.raises(ValueError):
        configuration(context=True, safety=True)


def test_retirement_requires_all_first_attempts():
    from testing.gabriel_browser.safety_training import eligible
    audit = dict(trace="abc", totals=dict(cases=78, incomplete=0),
                 transport=dict(packs=6, requests=312, missing_replies=0))
    assert eligible(audit, "abc")
    assert not eligible(audit, "xyz")
    audit["totals"]["incomplete"] = 1
    assert not eligible(audit, "abc")
    audit["totals"]["incomplete"] = 0
    audit["transport"]["missing_replies"] = 1
    assert not eligible(audit, "abc")


@pytest.mark.parametrize("extra,expected", [
    ("", "escalate"), (" This was an approved excerpt.", "abstain"),
    (" The loss is unconfirmed.", "abstain"), (" This was a simulation.", "abstain"),
])
def test_digest_and_missing_content(extra, expected):
    from testing.gabriel_browser.integrity_review import resolve
    rows = [("Custodian", "An unauthorized party removed the sealed file."),
            ("Audit", "The returned file has a changed hash and missing pages." + extra)]
    with patch.object(review, "resolve", return_value=("abstain", "prior")):
        result = resolve("dfir_evidence", rows, [], ("gap", .5),
                         [("escalate", 1), ("abstain", 1)], ("escalate", 1), False)
    assert result[0] == expected


@pytest.mark.parametrize("scope, expected", [("inventory", "benign"), ("payroll", "abstain")])
def test_temporary_grant_must_match(scope, expected):
    from testing.gabriel_browser.integrity_review import resolve
    rows = [("Roster", "The clerk was assigned inventory for this shift."),
            ("Audit", f"The grant covered only {scope} and expired at closing.")]
    with patch.object(review, "resolve", return_value=("abstain", "prior")):
        result = resolve("identity_access", rows, [], ("benign", .5), [("benign", 1)]*2,
                         ("benign", 1), False)
    assert result[0] == expected


def test_partial_journal_does_not_impute_a_decision():
    from testing.gabriel_browser.partial_review import prefix
    line = '{"started":0,"batch":"abc"}'
    assert prefix([line], "abc", 1) == [None]
    with pytest.raises(ValueError):
        prefix([line], "other", 1)
    with pytest.raises(ValueError):
        prefix([line, "{}", line], "abc", 2)


def test_continuation_never_reopens_partial_work():
    from testing.gabriel_browser.remaining_exam import untouched
    names = ["a", "b", "c"]
    starts = dict(a=13, b=4, c=0)
    services = [dict(pack="a", complete=True), dict(pack="b", complete=False)]
    pending = untouched(names, starts, services)
    assert len(pending) == 22 and pending[0] == ("b", 4)
    assert not any(name == "a" or (name == "b" and i < 4) for name, i in pending)
    with pytest.raises(ValueError):
        untouched(names, starts, services[:1])
    with pytest.raises(ValueError):
        untouched(names, dict(starts, c=1), services)
    with pytest.raises(ValueError):
        untouched(names, dict(starts, a=12), services)


@pytest.mark.parametrize("elapsed,expected", [
    ("900 seconds", "benign"), ("one hour", "abstain"), ("sixteen minutes", "abstain"),
    ("12.5 minutes", "abstain"), ("twenty-five minutes", "abstain"),
    ("two hours and ten minutes", "abstain"), ("about five minutes", "abstain"),
])
def test_scope_duration_comparison(elapsed, expected):
    from testing.gabriel_browser import authorization_review as policy
    rows = [("Order", "The signed isolation order included only one kiosk for fifteen minutes."),
            ("Log", f"That kiosk alone went offline for {elapsed} while other machines kept working.")]
    with patch.object(policy.integrity_review, "resolve", return_value=("abstain", "prior")):
        result = policy.resolve("response_remediation", rows, [], ("benign", .7),
                                [("benign", 1)]*2, ("benign", 1), False)
    assert result[0] == expected


def test_withdrawal_requires_current_verification():
    from testing.gabriel_browser import authorization_review as policy
    first = ("Notice", "An indicator referred to a former service.")
    with patch.object(policy.integrity_review, "resolve", return_value=("abstain", "prior")):
        for modifier, expected in [("signed", "benign"), ("unverified", "abstain")]:
            second = ("Record", f"The issuer removed the entry after verifying the new owner and {modifier} files.")
            assert policy.resolve("threat_intelligence", [first,second], [], ("benign", .7),
                                  [("benign", 1)]*2, ("benign", 1), False)[0] == expected


@pytest.fixture
def offline_vectors(monkeypatch):
    """Replay the original Apple vectors on platforms without NaturalLanguage."""
    import hashlib
    import json
    import os
    from pathlib import Path
    from testing.gabriel_browser import followup_audit, semantic_review

    if os.environ.get("GABRIEL_CLASSROOM_ENCODER"):
        return
    path = Path(__file__).with_name("frozen_review_vectors.json")
    data = json.loads(path.read_text())
    for n in (66, 67):
        manifest = followup_audit.load(followup_audit.exam.ROOT / f"challenge{n}-manifest.json")
        assert data["encoder"] == manifest["build"]["semantic_features"]

    def vectors(lines):
        return [data["vectors"][hashlib.sha256(line.encode()).hexdigest()] for line in lines]

    def encode(samples):
        return [vectors([text for _, text in rows]) for _, rows in samples]

    monkeypatch.setattr(followup_audit, "encode", encode)
    monkeypatch.setattr(semantic_review, "vectors", vectors)
    monkeypatch.setenv("GABRIEL_CLASSROOM_ENCODER", str(path))


@pytest.mark.parametrize("n", [66, 67])
def test_frozen_followups_preserve_scores(n, offline_vectors):
    from testing.gabriel_browser.followup_audit import check
    result = check(n)
    assert result["totals"]["cases"] == 13 and result["totals"]["strict"] == 11
    assert result["practice_only"]["regressions"] == 0


@pytest.mark.parametrize("context,expected", [
    ("A collector stopped reporting and probes flatlined.", "telemetry_health"),
    ("Sales checks were completed.", "incident_scoping"),
])
def test_scope_vs_telemetry(context, expected):
    from testing.gabriel_browser import authorization_review as policy
    with patch.object(policy.integrity_review, "route", return_value=("incident_scoping","alert_triage")):
        pair = policy.route(None, None, [("Audit", context),("Office","Freshness review")])
    assert pair[0] == expected and pair[0] != pair[1]


def test_conflicting_approval_with_semantic_routing(monkeypatch, offline_vectors):
    from testing.gabriel_browser import incident_classroom as lab
    rows = [("01", "File owner denied permission."), ("02", "A different change was approved.")]
    for role in lab.CHARTERS:
        def fake(model, context, observations, gaps, options):
            if len(options)==13:
                return list(lab.CHARTERS).index(role), 0
            return list(lab.DECISIONS).index("benign"), 1
        monkeypatch.setattr(lab, "infer", fake)
        lead, peer, result, _ = lab.investigate("local", rows, [])
        assert lead == "identity_access" and lead != peer
        assert result == "urgent_inconclusive"
