from unittest.mock import patch
import pytest
from testing.gabriel_browser import outcome_review as review


@pytest.mark.parametrize("extra,expected", [
    ("", "benign"), (" but a backup failed", "abstain"),
    (" except one order", "abstain"), (" with missing jobs", "abstain"),
])
def test_functional_test_requires_full_recovery(extra, expected):
    rows = [("Image record", "Restored server matched the signed baseline. All files reconciled."),
            ("Test log", "Independent checks passed after a reboot"+extra)]
    args = ("recovery_learning", rows, [], ("benign", .10), [("benign",0)]*2, ("benign",0))
    with patch.object(review.bounded_loss, "resolve", return_value=("abstain","open_question")):
        assert review.resolve(*args, False)[0] == expected
        assert review.resolve(*args, True)[0] == "abstain"


def test_missing_patch_proof_does_not_establish_safety():
    rows = [("Vendor", "Separate patch required"), ("Inventory", "Unreadable result, unchanged version")]
    args = ("exposure_vulnerability", rows, [], ("attack", .04), [("benign",1)]*2, ("abstain",1))
    with patch.object(review.bounded_loss, "resolve", return_value=("urgent_inconclusive","unresolved_risk")):
        assert review.resolve(*args, False)[0] == "abstain"
        assert review.resolve(*args, True)[0] == "urgent_inconclusive"


@pytest.mark.parametrize("state,duplicate,expected", [
    ("sent", False, True), ("failed", False, False), ("sent", True, False)
])
def test_disputed_transfer_cannot_complete_chain(state, duplicate, expected):
    from gabriel.identity.browser_delivery import link_operations

    transfer = dict(role="sender", state=state, entity="host", operation_id="op", time="time",
                    subjects=dict(trace_id="trace", account="user"), key="one")
    samples = [dict(evidence="sent", transfers=[transfer])]
    if duplicate:
        samples.append(dict(evidence="other", transfers=[dict(transfer, key="two")]))
    group = dict(state="disputed", sides=dict(sender=["sent"]))
    path = [dict(description="network (success)", time="time", evidence=["observed"])]
    link_operations([group], samples, {("host","trace","user","op","time"): (path,1,None,[])})
    assert "operation_link" not in group
    assert bool(group.get("preceding_activity")) == expected


@pytest.mark.parametrize("archive,hold", [
    ("North wing delivered 42. South wing delivered all 70.", True),
    ("South wing delivered 12. North wing delivered all 50.", False),
    ("Received 50 records.", False),
    ("Only 19 are visible. The archive stored only 43.", True),
])
def test_control_batch_does_not_settle_missing_records(archive, hold):
    from testing.gabriel_browser.accounting_review import shortfall

    assert shortfall([("Counter", "The north wing counter advanced by 50 events."),
                      ("Archive", archive)]) is hold


@pytest.mark.parametrize("state,sides,owner", [
    ("unconfirmed", ["sender"], "dfir_evidence"),
    ("unconfirmed", ["receiver"], "incident_scoping"),
    ("disputed", ["sender"], None),
    ("reported_delivery", ["receiver","sender"], "identity_access"),
    ("reported_delivery", ["receiver","sender","approval"], None),
    ("incomplete", ["receiver"], None),
])
def test_missing_side_withdraws_when_resolved(state,sides,owner):
    from gabriel.identity.browser_delivery import missing_record

    result = missing_record(dict(state=state, sides={k:[k] for k in sides}))
    assert (result[0] if result else None) == owner


@pytest.mark.parametrize("event,proof,expected", [
    ("Duplicate rule raised one alert.", "Expected one alert.", "benign"),
    ("Duplicate rule stayed silent.", "Expected one alert.", "abstain"),
    ("Duplicate rule raised one alert.", "Expected one alert but the other failed.", "abstain"),
])
def test_acceptance_requires_agreement(event, proof, expected):
    from testing.gabriel_browser import reconciliation_review as rule

    rows = [("Replay",event),("Acceptance criteria",proof)]
    with patch.object(rule.accounting_review, "resolve", return_value=("abstain","open_question")):
        args = ("detection_engineering", rows, [], ("gap",.1), [("benign",1)]*2, ("benign",1))
        assert rule.resolve(*args, False)[0] == expected
        assert rule.resolve(*args, True)[0] == "abstain"


def test_short_receipt_count_requires_review_without_overriding_harm():
    from testing.gabriel_browser import reconciliation_review as rule

    rows = [("Journal", "Client committed 41 updates."), ("Archive","Only 19 receipts for that interval.")]
    assert rule.missing_receipts(rows)
    with patch.object(rule.accounting_review, "resolve", return_value=("escalate","credible_harm")):
        args = ("telemetry_health", rows, [], ("attack",.1), [("escalate",1), ("abstain",1)], ("escalate",1))
        assert rule.resolve(*args, False)[0] == "abstain"
        assert rule.resolve(*args, True)[0] == "escalate"
