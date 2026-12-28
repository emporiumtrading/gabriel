"""Blind to labels, the room sees only simulated audit tables."""
from uuid import uuid4
import pytest
from gabriel.identity.local_investigation import LocalRoom
from test_local_investigation import record
from test_investigation_report import render


def row(role, state, minute=3, size="120", key="Job45", scope="external"):
    return (
        "\t\tTimeGenerated\tOrigin host\tTransfer ID\tObject ID\tDestination ID\tDestination scope\tRecord type\tResult\tBytes\tAccountName\n\t"
        + "\t".join(
            [
                f"2026-01-01T09:{minute:02d}:00Z",
                "node-52",
                key,
                "item-112",
                "store-45",
                scope,
                role,
                state,
                size,
                "actor-19",
            ]
        )
    )


def test_delivery_revoked_by_late_conflict():
    room = LocalRoom(uuid4())
    key = uuid4().hex
    record(room, 1, row("receiver", "received", 5, key=key))
    assert room.report["event_questions"][0]["owner"] == "threat_hunting"
    record(room, 2, row("approval", "denied", 1, "0", key))
    assert room.report["deliveries"][0]["state"] == "unconfirmed"
    record(room, 3, row("sender", "sent", key=key))
    assert room.report["incident_brief"]["action"] == "Prompt review"
    report = render(room)
    for text in (
        "matching delivery (external scope)",
        "Receiver [1]",
        "Approval [2]",
        "Sender [3]",
    ):
        assert text in report
    for text in (key, "node-52", "item-112", "actor-19", "store-45"):
        assert text not in report and text not in str(room.report)
    assert sum(len(s["reported_events"]) for s in room.samples) == 1
    record(room, 4, row("sender", "blocked", key=key))
    assert room.report["incident_brief"]["action"] == "Reconcile sources"
    assert "matching delivery" not in render(room)


@pytest.mark.parametrize(
    "data,expected",
    [
        (row("receiver", "received", 2), "disputed"),
        (row("receiver", "received", 22), "unconfirmed"),
        (row("receiver", "received", 5, "119"), "disputed"),
        (row("receiver", "received", 5, scope="internal"), "disputed"),
        (row("receiver", "received", 5).replace("actor", "Actor"), "disputed"),
        (row("receiver", "received", 5).replace("item", "Item"), "disputed"),
        (row("receiver", "received", 5, key="job45"), "unconfirmed"),
        (row("receiver", "rejected", 5), "interrupted"),
        (row("receiver", "received", 5, "0"), "incomplete"),
        (row("receiver", "received", 5, key="redacted"), "incomplete"),
        (row("receiver", "received", 5).replace("2026", "2030"), "incomplete"),
        (row("receiver", "received", 5) + "\n\tbad\trow", "incomplete"),
        (
            row("receiver", "received", 5) + "\n" + row("approval", "denied", 6, "0"),
            "disputed",
        ),
    ],
)
def test_no_unjustified_escalation(data, expected):
    room = LocalRoom(uuid4())
    record(room, 1, row("sender", "sent"))
    record(room, 2, data)
    assert room.report["deliveries"][0]["state"] == expected
    assert "matching delivery" not in render(room)
    assert not any(p["state"] == "prompt_review" for p in room.report["priorities"])


def test_same_tab_insufficient_and_internal_approval():
    room = LocalRoom(uuid4())
    receiver = row("receiver", "received", 6, scope="internal")
    record(room, 1, row("sender", "sent", scope="internal") + "\n" + receiver)
    assert room.report["deliveries"][0]["state"] == "unconfirmed"
    record(room, 2, receiver)
    assert room.report["event_questions"][0]["owner"] == "identity_access"
    record(room, 3, row("approval", "approved", 1, "0", scope="internal"))
    assert "matching delivery (internal scope)" in render(room)
    assert room.report["deliveries"][0]["authority"] == "approved"


def test_supervisor_only_receives_fixed_transfer_states():
    from gabriel.identity.hermes_dispatch import validated, TRANSFER_GUIDANCE

    packet = dict(
        options=["threat_hunting"], gaps=[], prior=[], last=[], conflict=False
    )
    for state in TRANSFER_GUIDANCE:
        assert validated(dict(packet, transfer=state))["transfer"] == state
    for raw in (["unconfirmed"], None, "actor-19", "sent", "reported_delivery extra"):
        with pytest.raises(ValueError):
            validated(dict(packet, transfer=raw))


def test_losing_a_contradiction_does_not_upgrade_the_remaining_claims():
    from gabriel.identity import browser_delivery
    from gabriel.identity.local_investigation import update_views

    room = LocalRoom(uuid4())
    record(room, 1, row("sender", "blocked"))
    record(room, 2, row("sender", "sent"))
    record(room, 3, row("receiver", "received", 5))
    samples = room.samples
    for i in range(22):
        sample = dict(
            samples[0],
            page=str(i),
            evidence=str(uuid4()),
            transfers=[dict(samples[0]["transfers"][0], key=str(uuid4()))],
        )
        samples = update_views(samples, sample)
    assert len(samples) == 24
    assert room.samples[0] not in samples
    assert {d["state"] for d in browser_delivery.assess(samples)} == {"incomplete"}


@pytest.mark.parametrize("seed", range(13))
def test_shuffled_manifests(seed):
    """Six independent rooms per permutation. Labels remain in the grader."""
    from random import Random

    rng = Random(seed)
    for outcome, approval, expected in [
        ("received", "denied", "reported_delivery"),
        ("received", "approved", "reported_delivery"),
        ("rejected", "denied", "interrupted"),
        ("short", "denied", "disputed"),
        ("other", "denied", "unconfirmed"),
        ("missing", "unknown", "unconfirmed"),
    ]:
        room = LocalRoom(uuid4())
        key = uuid4().hex
        amount = rng.randrange(100, 10000000)
        minute = rng.randrange(4, 40)
        records = [
            row("sender", "sent", minute, str(amount), key),
            row("approval", approval, minute - 2, "0", key),
        ]
        if outcome != "missing":
            records.append(
                row(
                    "receiver",
                    "rejected" if outcome == "rejected" else "received",
                    minute + rng.randrange(1, 16),
                    str(amount - int(outcome == "short")),
                    key if outcome != "other" else uuid4().hex,
                )
            )
        rng.shuffle(records)
        for tab, table in enumerate(records, 1):
            labels, values = table.splitlines()
            columns = list(zip(labels.strip().split("\t"), values.strip().split("\t")))
            rng.shuffle(columns)
            content = (
                "\t\t"
                + "\t".join(x for x, _ in columns)
                + "\n\t"
                + "\t".join(y for _, y in columns)
            )
            record(room, tab, content)
        assert {x["state"] for x in room.report["deliveries"]} == {expected}
        assert any(
            p["state"] == "prompt_review" for p in room.report["priorities"]
        ) == (approval == "denied" and outcome == "received")
        assert key not in render(room)
        room.close()


@pytest.mark.parametrize(
    "permission,choice,action,agreed",
    [
        ("approved", "scope", "Verify approved scope", True),
        ("denied", "escalate", "Prompt review", True),
        ("unknown", "authority", "Verify authorization", True),
        ("denied", "scope", "Prompt review", False),
        ("approved", "escalate", "Review model disagreement", False),
        ("unknown", "invalid", "Verify authorization", None),
    ],
)
def test_recommendation_is_cited_and_revocable(
    monkeypatch, permission, choice, action, agreed
):
    from gabriel.identity import hermes_dispatch
    from test_browser_timing import capture

    room = LocalRoom(uuid4())
    refs = [record(room, 1, row("sender", "sent"))]
    if permission != "unknown":
        refs.append(record(room, 2, row("approval", permission, 1, "0")))
    values = capture(room, "unused", 4, "Observed")
    values["content"] = row("receiver", "received", 5)
    packets = []

    def request(root, packet, cancelled):
        hermes_dispatch.validated(packet)
        if "disposition" in packet:
            packets.append(packet)
            return choice
        return None

    monkeypatch.setattr(hermes_dispatch, "request", request)
    plan = room.plan(room.case, [], **values)
    assert packets == [
        dict(
            disposition=dict(
                sender="sent", receiver="received", bytes="same", approval=permission
            )
        )
    ]
    values["orientation"]["supervision"] = plan
    room.record(room.case, **values)
    (group,) = room.report["deliveries"]
    assert group.get("agreement") is agreed
    assert group.get("followup_owner") == (
        "dfir_evidence"
        if agreed is False
        else {
            "escalate": "response_remediation",
            "scope": "incident_scoping",
            "authority": "identity_access",
        }.get(choice)
    )
    assert "transfer_review" not in str(room.report)
    assert room.report["incident_brief"]["action"] == action
    assert set(room.report["incident_brief"]["evidence"]) == set(
        refs + [values["evidence"]]
    )
    assert ("Model disagreement" in render(room)) == (agreed is False)
    assert ("Local model recommendation" in render(room)) == (agreed is not None)
    record(room, 4, row("receiver", "received", 5, "121"))
    assert "Local model recommendation" not in render(room)
    assert room.report["incident_brief"]["action"] == "Reconcile sources"


def test_disposition_rejects_free_text_and_extra_fields():
    from gabriel.identity.hermes_dispatch import validated

    packet = dict(sender="sent", receiver="received", approval="unknown", bytes="same")
    for bad in [
        None,
        [],
        {},
        dict(packet, sender="actor-19"),
        dict(packet, bytes=123),
        dict(packet, host="example"),
        dict(packet, approval=["approved"]),
    ]:
        with pytest.raises(ValueError):
            validated(dict(disposition=bad))


def test_cancellation_discards_advice():
    from gabriel.identity import browser_delivery

    room = LocalRoom(uuid4())
    record(room, 1, row("sender", "sent"))
    record(room, 2, row("receiver", "received", 5))
    assert (
        browser_delivery.decide(
            room.report["deliveries"],
            room.samples,
            lambda *_: "authority",
            lambda: True,
        )
        is None
    )


@pytest.mark.parametrize(
    "error",
    [
        "unbound",
        "wrong_type",
        "extra",
        "invalid_action",
        "invalid_permission",
        "old_binary",
        "oversize",
        None,
    ],
)
def test_native_receipt_must_match_before_permission_review(monkeypatch, error):
    import json
    import subprocess
    from gabriel.identity import browser_delivery

    calls = []

    def reply(cmd, **kwargs):
        calls.append(kwargs["input"])
        if len(calls) == 1:
            answer = dict(
                receipt="received", sent=True, equal=True, recommendation="permission"
            )
            if error == "unbound":
                answer["receipt"] = "rejected"
            if error == "wrong_type":
                answer["sent"] = 1
            if error == "extra":
                answer["extra"] = "raw"
            if error == "invalid_action":
                answer["recommendation"] = "scope"
            if error == "old_binary":
                answer = 0
            if error == "oversize":
                answer["extra"] = "x" * 600
        else:
            answer = dict(
                permission="approved" if error == "invalid_permission" else "denied",
                recommendation="escalate",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(answer))

    monkeypatch.setattr(subprocess, "run", reply)
    values = dict(sender="sent", receiver="received", approval="denied", bytes="same")
    if error:
        with pytest.raises(ValueError):
            browser_delivery.propose("model", values, lambda: None)
    else:
        assert browser_delivery.propose("model", values, lambda: None) == "escalate"
    assert len(calls) == (2 if error in {None, "invalid_permission"} else 1)
    assert "denied" not in calls[0]


def test_native_closing_decision_cannot_bypass_receipt_conflict(monkeypatch):
    import subprocess
    from gabriel.identity import browser_delivery

    calls = []

    def propose(cmd, **kwargs):
        calls.append(kwargs["input"])
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout='{"sent":true,"receipt":"received","equal":false,"recommendation":"permission"}',
        )

    monkeypatch.setattr(subprocess, "run", propose)
    values = dict(
        sender="sent", receiver="received", approval="approved", bytes="different"
    )
    with pytest.raises(ValueError):
        browser_delivery.propose("model", values, lambda: None)
    assert len(calls) == 1


def test_new_receipt_redirects_only_contributing_tabs_until_withdrawal(monkeypatch):
    from gabriel.identity import hermes_dispatch
    from test_browser_timing import capture

    room = LocalRoom(uuid4())
    for tab, content in [("one", row("sender", "sent")), ("other", "Overview")]:
        values = capture(room, "unused", 4, "Observed")
        values.update(lease=tab, content=content)
        room.record(room.case, **values)
    assert room.pending_routes("one") == []
    values = capture(room, "unused", 4, "Observed")
    values["content"] = row("receiver", "received", 5)
    monkeypatch.setattr(
        hermes_dispatch,
        "request",
        lambda root, packet, cancelled: "authority"
        if "disposition" in packet
        else None,
    )
    values["orientation"]["supervision"] = room.plan(room.case, [], **values)
    room.record(room.case, **values)
    audit = values["orientation"]["read_only_candidates"][0]
    assert room.pending_routes("one") == [audit]
    assert room.pending_routes("other") == []
    assert room.report["deliveries"][0]["followup_owner"] == "identity_access"
    record(room, 4, row("sender", "failed"))
    assert room.pending_routes("one") == []
    assert "followup_owner" not in room.report["deliveries"][0]
