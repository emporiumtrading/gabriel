"""Offline identity investigations. All identifiers are fictional."""
from uuid import uuid4
import pytest
from gabriel.identity.local_investigation import LocalRoom, coordinate
from gabriel.identity import hermes_dispatch
from test_local_investigation import record
from test_investigation_report import render
from test_browser_timing import capture


def entry(
    key,
    minute,
    state="unknown",
    outcome="unknown",
    audience="expected",
    entity="user-78",
):
    return (
        "\t\tEntity ID\tEvent time\tToken ID\tState\tOutcome\tAudience"
        f"\n\t{entity}\t2026-01-01T02:{minute:02}:00Z\t{key}\t{state}\t{outcome}\t{audience}"
    )


@pytest.mark.parametrize(
    "when,state,outcome,expected,action",
    [
        (17, "unknown", "success", "after", "Prompt review"),
        (17, "active", "success", "reactivated", "Verify token history"),
        (17, "unknown", "denied", "denied", "Verify token history"),
        (13, "unknown", "success", "before", "Verify token history"),
        (15, "unknown", "success", "conflict", "Reconcile sources"),
    ],
)
def test_order_and_decoys(when, state, outcome, expected, action):
    room = LocalRoom(uuid4())
    key = uuid4().hex
    use = record(room, 1, entry(key, when, state, outcome))
    record(room, 2, entry(key, 9, "revoked", entity="user-89"))
    record(room, 3, entry(uuid4().hex, 9, "revoked"))
    revoked = record(room, 4, entry(key, 15, "revoked"))
    (group,) = room.report["token_reviews"]
    assert group["code"] == expected and set(group["evidence"]) == {use, revoked}
    assert room.report["incident_brief"]["action"] == action
    assert room.report["attack_status"] == "unknown"
    assert coordinate(room.case, room.samples)["token_reviews"] == [group]
    text = render(room)
    assert key not in text and "user-78" not in text and "Token history" in text
    role = room.report["roles"]["identity_access"]
    skill = next(
        x
        for x in [role["skill"], *role["additional_skills"]]
        if x["name"] == "detect_suspicious_token_usage"
    )
    assert skill["executed"] and {use, revoked} <= set(skill["evidence"])
    room.close()


def test_retract_after_change_and_keep_explanation():
    room = LocalRoom(uuid4())
    key = uuid4().hex
    record(room, 1, entry(key, 7, "revoked"))
    record(room, 2, entry(key, 19, outcome="success"))
    assert room.report["token_reviews"][0]["code"] == "after"
    record(room, 3, entry(key, 10, "active"))
    assert room.report["token_reviews"][0]["code"] == "reactivated"
    assert "Prompt review" not in render(room)
    record(room, 2, entry(key, 19, outcome="success", audience="unexpected"))
    assert room.report["token_reviews"][0]["code"] == "unexpected"
    record(room, 2, "no supported rows")
    assert not room.report["token_reviews"]
    room.close()


def test_disclosure_and_model_route(monkeypatch):
    room = LocalRoom(uuid4())
    key = uuid4().hex
    record(room, 1, entry(key, 1, "revoked"))
    args = capture(room, key, 4, "Observed")
    args["content"] = entry(key, 3, outcome="success")

    def choose(root, packet, cancelled):
        hermes_dispatch.validated(packet)
        assert packet["token_review"] == "after"
        assert key not in str(packet) and "user-78" not in str(packet)
        with pytest.raises(ValueError):
            hermes_dispatch.validated(dict(packet, token_review=key))
        return "dfir_evidence"

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    plan = room.plan(room.case, [], **args)
    args["orientation"]["supervision"] = plan
    assert plan["token_review"] == "after"
    assert room.record(room.case, **args)[1].endswith("/evidence")
    room.close()


def test_same_record_success_and_revocation_not_a_sequence():
    room = LocalRoom(uuid4())
    record(room, 1, entry(uuid4().hex, 4, "revoked", "success"))
    (group,) = room.report["token_reviews"]
    assert group["code"] == "revoked_success"
    assert "same record" in render(room)
    assert room.report["incident_brief"]["action"] == "Prompt review"
    room.close()


def test_denials_cannot_hide_a_late_escalation():
    room = LocalRoom(uuid4())
    first = entry(uuid4().hex, 1, "active", "denied")
    lines = [first] + [
        entry(uuid4().hex, minute, "active", "denied").splitlines()[1]
        for minute in range(2, 22)
    ]
    record(room, 1, "\n".join(lines))
    ref = record(room, 2, entry(uuid4().hex, 30, "active", "success", "unexpected"))
    assert room.report["token_reviews"][0]["code"] == "unexpected"
    assert room.report["incident_brief"]["evidence"] == [ref]
    assert room.report["token_reviews_omitted"] == 6
    room.close()
