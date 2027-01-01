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


@pytest.mark.parametrize(
    "revocation,choice,action,agreement",
    [
        (2, "escalate", "Prompt review", True),
        (2, "verify", "Prompt review", False),
        (12, "escalate", "Review model disagreement", False),
        (12, "verify", "Verify token history", True),
    ],
)
def test_independent_review_and_replay(
    monkeypatch, revocation, choice, action, agreement
):
    from gabriel.identity import browser_review

    room = LocalRoom(uuid4())
    room.queue = "isolated"
    key = uuid4().hex
    record(room, 1, entry(key, revocation, "revoked"))
    args = capture(room, key, 8, "Observed")
    args["content"] = entry(key, 8, outcome="success")
    calls = []

    def choose(root, packet, cancelled):
        hermes_dispatch.validated(packet)
        if "identity_observation" in packet:
            calls.append(packet)
            assert packet == dict(
                identity_observation=dict(
                    outcome="success",
                    audience="expected",
                    status="revoked" if revocation < 8 else "unknown",
                )
            )
            return dict(
                packet["identity_observation"],
                question="source clocks",
                recommendation=choice,
            )
        assert "dfir_evidence" in packet["pending"]
        return "dfir_evidence"

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    decision = room.plan(room.case, [], **args)
    args["orientation"]["supervision"] = decision
    room.record(room.case, **args)
    assert len(calls) == 1
    report = room.report
    (group,) = report["token_reviews"]
    assert group["agreement"] is agreement
    assert group["followup_owner"] == "dfir_evidence"
    assert report["incident_brief"]["action"] == action
    assert coordinate(room.case, room.samples)["token_reviews"] == [group]
    for text in (render(room), browser_review.render("/case", report, 1)):
        assert "On-device recommendation" in text and key not in text
        assert ("model and evidence checks disagree" in text) != agreement
    assert "identity_assessments" not in str(report["sources"])
    decision["identity_assessments"][0]["binding"] = "0" * 64
    assert (
        "recommendation" not in coordinate(room.case, room.samples)["token_reviews"][0]
    )
    record(room, 1, entry(key, 10, "revoked"))
    assert "recommendation" not in room.report["token_reviews"][0]
    room.close()


@pytest.mark.parametrize(
    "bad",
    [
        dict(status="unknown"),
        dict(outcome="denied"),
        dict(audience="unexpected"),
        dict(question="https://site.invalid"),
        dict(recommendation="clear"),
        dict(recommendation=[]),
        dict(extra="untrusted"),
    ],
)
def test_misread_decision_is_never_accepted(bad):
    from gabriel.identity import token_review

    values = dict(status="revoked", outcome="success", audience="expected")
    answer = dict(values, question="source clocks", recommendation="escalate")
    assert token_review.accepted(values, dict(answer, **bad)) is None
    with pytest.raises(ValueError):
        hermes_dispatch.validated(
            dict(identity_observation=dict(values, raw="private"))
        )


def test_cancel_review_and_deduplicate_identical_observations():
    from gabriel.identity import token_review

    room = LocalRoom(uuid4())
    a, b = uuid4().hex, uuid4().hex
    record(
        room,
        1,
        entry(a, 3, "revoked", "success")
        + "\n"
        + entry(b, 3, "revoked", "success").splitlines()[1],
    )
    calls = []

    def ask(packet, cancelled):
        calls.append(packet)
        return dict(
            packet["identity_observation"],
            question="source clocks",
            recommendation="escalate",
        )

    saved = token_review.decide(room.samples, ask, lambda: False)
    assert len(calls) == 1 and len({s["binding"] for s in saved}) == 2
    assert token_review.decide(room.samples, ask, lambda: len(calls) > 1) is None
    room.close()


def test_retry_review_reopens_only_contributing_routes_and_rechecks_evidence(monkeypatch):
    from gabriel.identity import browser_review

    room = LocalRoom(uuid4())
    room.queue = "isolated"
    key = "Case-" + uuid4().hex
    for lease, text in [("issuer", entry(key, 1, "revoked")), ("other", "Inventory")]:
        values = capture(room, key, 1, "Observed")
        values.update(lease=lease, content=text)
        room.record(room.case, **values)
    args = capture(room, key, 3, "Observed")
    args["content"] = entry(key, 3, outcome="denied")

    def reviewer(root, packet, cancelled):
        if "identity_observation" in packet:
            return dict(packet["identity_observation"], recommendation="retry",
                        question="later attempts")
        return None

    monkeypatch.setattr(hermes_dispatch, "request", reviewer)
    args["orientation"]["supervision"] = room.plan(room.case, [], **args)
    room.record(room.case, **args)
    traffic = args["orientation"]["read_only_candidates"][2]

    def result():
        return next(t["later_attempt"] for t in room.report["token_reviews"]
                    if "later_attempt" in t)

    assert result()["state"] == "open"
    assert browser_review.pending_checks(room.report) == ["laterAttempts"]
    assert room.pending_routes("issuer") == [traffic]
    assert room.pending_routes("other") == []

    def observe(number, text):
        return record(room, "history", text, page=f"events/{number}")

    observe(1, entry(key, 5, outcome="success", entity="user-79"))
    observe(2, entry(key.upper(), 5, outcome="success"))
    observe(3, entry(key, 2, outcome="success"))
    assert result()["state"] == "open"
    late = observe(4, entry(key, 9, outcome="success"))
    assert result()["evidence"] == [late]
    assert not browser_review.pending_checks(room.report)
    assert room.pending_routes("issuer") == []
    observe(5, entry(key, 4, outcome="denied"))
    first = observe(6, entry(key, 6, outcome="success"))
    assert result()["state"] == "success" and result()["evidence"] == [first]
    for output in (render(room), browser_review.render("/case", room.report, 8)):
        assert "Later success reported" in output and key not in output
    observe(7, entry(key, 6, outcome="denied"))
    assert result()["evidence"] == [late]
    observe(8, entry(key, 9, outcome="denied"))
    assert result()["state"] == "conflict"
    assert browser_review.pending_checks(room.report) == ["laterAttempts"]
    assert room.pending_routes("issuer") == [traffic]
    assert coordinate(room.case, room.samples)["token_reviews"] == room.report["token_reviews"]
    observe(9, entry(key, 3, outcome="success"))
    assert not any("later_attempt" in t for t in room.report["token_reviews"])
    assert room.pending_routes("issuer") == []
    room.close()


def test_later_attempt_can_be_routine_without_generating_another_alert(monkeypatch):
    room = LocalRoom(uuid4())
    room.queue = "isolated"
    key = uuid4().hex
    args = capture(room, key, 3, "Observed")
    args["content"] = entry(key, 3, "active", "denied")

    def reviewer(root, packet, cancelled):
        if "identity_observation" in packet:
            return dict(packet["identity_observation"], recommendation="retry",
                        question="later attempts")
        return None

    monkeypatch.setattr(hermes_dispatch, "request", reviewer)
    args["orientation"]["supervision"] = room.plan(room.case, [], **args)
    room.record(room.case, **args)
    ref = record(room, 1, entry(key, 4, "active", "denied"))
    answer = next(t["later_attempt"] for t in room.report["token_reviews"] if "later_attempt" in t)
    assert answer["state"] == "denied" and answer["evidence"] == [ref]
    success = record(room, 2, entry(key, 8, "active", "success"))
    assert [t["code"] for t in room.report["token_reviews"]] == ["denied", "denied"]
    answer = next(t["later_attempt"] for t in room.report["token_reviews"] if "later_attempt" in t)
    assert answer["state"] == "success" and answer["evidence"] == [success]
    assert room.report["incident_brief"]["action"] == "Verify token history"
    room.close()
