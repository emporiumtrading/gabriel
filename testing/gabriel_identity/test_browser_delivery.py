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
