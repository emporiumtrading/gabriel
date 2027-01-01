"""Cross-check synthetic identity observations and external delivery claims."""
from uuid import uuid4

import pytest
from gabriel.identity import browser_review, hermes_dispatch
from gabriel.identity.local_investigation import LocalRoom, coordinate
from test_browser_delivery import row
from test_browser_timing import capture
from test_token_review import entry
from test_investigation_report import render
from test_local_investigation import record


def sender(token, subject="user-78", minute=3, key="Job45"):
    head, body = row("sender", "sent", minute, key=key).splitlines()
    return (
        head + "\tToken ID\tToken subject ID\n" + body + "\t" + token + "\t" + subject
    )


def identity(token, minute=3, outcome="success"):
    return entry(token, minute, outcome=outcome).replace("T02:", "T09:")


def setup_case():
    room = LocalRoom(uuid4())
    token = "Case-" + uuid4().hex
    refs = [
        record(room, 1, row("receiver", "received", 5)),
        record(room, 2, sender(token)),
        record(room, 3, row("approval", "approved", 1, "0")),
        record(room, 4, identity(token)),
        record(room, 5, entry(token, 2, "revoked").replace("T02:", "T09:")),
    ]
    return room, token, refs


def test_approved_delivery_does_not_clear_reported_revocation():
    room, token, refs = setup_case()
    (group,) = room.report["deliveries"]
    link = group["identity_link"]
    assert group["authority"] == "approved" and link["state"] == "urgent"
    assert set(link["evidence"]) == set(refs)
    assert link["use_evidence"] == [refs[4], refs[3]]
    assert set(room.report["incident_brief"]["evidence"]) == set(refs)
    assert room.report["attack_status"] == "unknown"
    assert coordinate(room.case, room.samples)["deliveries"] == [group]
    for output in [
        render(room),
        browser_review.render("/case", room.report, 5),
        str(room.report),
    ]:
        assert "Token and delivery review" in output
        assert (
            token not in output
            and "user-78" not in output
            and "token_key" not in output
        )
    # The approval is unchanged. An intervening active record challenges escalation.
    record(room, 6, entry(token, 2, "active").replace("T02:02:00", "T09:02:30"))
    assert room.report["deliveries"][0]["identity_link"]["state"] == "context"
    assert "Prompt review" not in render(room)
    assert room.report["incident_brief"]["action"] == "Verify approved scope"
    room.close()


@pytest.mark.parametrize(
    "change",
    [
        "case",
        "token",
        "instant",
        "receiver",
        "second",
        "missing",
        "unbound",
        "zero",
        "disputed",
    ],
)
def test_remove_unreliable_connection(change):
    room, token, refs = setup_case()
    tab, data = {
        "case": (2, sender(token, subject="User-78")),
        "token": (2, sender(token.lower())),
        "instant": (2, sender(token, minute=4)),
        "receiver": (1, row("receiver", "rejected", 5)),
        "second": (6, sender(token, key="Job46")),
        "missing": (2, row("sender", "sent")),
        "unbound": (2, sender(token, subject="anonymous")),
        "zero": (2, sender("0" * 32)),
        "disputed": (6, sender(uuid4().hex)),
    }[change]
    changed_ref = record(room, tab, data)
    assert all("identity_link" not in d for d in room.report["deliveries"])
    assert "Token and delivery review" not in render(room)
    # The identity linkage must disappear. A separate disputed delivery
    # remains cited alongside the revocation, never as a verified transfer.
    expected = set(refs[3:])
    if change == "disputed":
        delivery, = room.report["deliveries"]
        assert delivery["state"] == "disputed"
        assert set(delivery["evidence"]) == {*refs[:3], changed_ref}
        expected.update(delivery["evidence"])
    assert set(room.report["incident_brief"]["evidence"]) == expected
    room.close()


def test_denial_conflicts_and_cannot_confirm_use():
    room, token, refs = setup_case()
    ref = record(room, 4, identity(token, outcome="denied"))
    link = room.report["deliveries"][0]["identity_link"]
    assert link["state"] == "conflict" and link["owner"] == "dfir_evidence"
    assert ref in link["evidence"] and refs[3] not in link["evidence"]
    assert room.report["incident_brief"]["action"] == "Reconcile sources"
    room.close()


def test_only_fixed_context_sent_to_supervisor(monkeypatch):
    room, token, refs = setup_case()
    args = capture(room, token, 3, "Observed")
    args["content"] = identity(token)

    def choose(root, packet, cancelled):
        hermes_dispatch.validated(packet)
        assert packet["linked_use"] == "urgent"
        assert token not in str(packet) and "user-78" not in str(packet)
        with pytest.raises(ValueError):
            hermes_dispatch.validated(dict(packet, linked_use="untrusted"))
        return "dfir_evidence"

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    plan = room.plan(room.case, [], **args)
    assert plan["lead"] == "dfir_evidence"
    room.close()


def test_late_urgent_link_keeps_its_own_citations_after_routine_approvals():
    room = LocalRoom(uuid4())
    for i, (role, result, minute, size) in enumerate((
        ("receiver", "received", 5, "120"),
        ("sender", "sent", 3, "120"),
        ("approval", "approved", 1, "0"),
    )):
        rows = [row(role, result, minute, size, key=f"Job{n}") for n in range(10, 20)]
        record(room, i + 1, "\n".join([rows[0]] + [r.splitlines()[1] for r in rows[1:]]))
    key = uuid4().hex
    refs = [
        record(room, 4, row("receiver", "received", 5)),
        record(room, 5, sender(key)),
        record(room, 6, row("approval", "approved", 1, "0")),
        record(room, 7, identity(key)),
        record(room, 8, entry(key, 2, "revoked").replace("T02:", "T09:")),
    ]
    assert len(room.report["deliveries"]) == 11
    assert room.report["deliveries"][0]["identity_link"]["state"] == "urgent"
    assert set(room.report["incident_brief"]["evidence"]) == set(refs)
    room.close()
