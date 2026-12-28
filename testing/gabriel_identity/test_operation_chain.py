"""Synthetic console observations. Expected links stay outside the investigation."""
from uuid import uuid4

import pytest

from gabriel.identity import browser_review
from gabriel.identity.local_investigation import LocalRoom
from test_browser_delivery import row as transfer
from test_browser_sequences import row
from test_investigation_report import render
from test_local_investigation import record


def tagged(table, op="op-AZ841", trace="f3"*16):
    header, data = table.split("\n")
    return f"{header}\tOperation ID\tTrace ID\n{data}\t{op}\t{trace}"


def activity(kind, minute, outcome="Success", decision=None, op="op-AZ841"):
    table = row(kind, minute, host="node-52", account="actor-19", outcome=outcome)
    table = table.replace("T07:", "T09:")
    if kind != "Network":
        return table
    header, data = table.split("\n")
    if decision:
        header += "\tAuthorized"
        data += "\t" + decision
    return header + "\tOperation ID\n" + data + "\t" + op


def scene(sender=None):
    room = LocalRoom(uuid4())
    texts = [
        transfer("receiver", "received", 5),
        activity("Network", 3, decision="No"),
        sender or tagged(transfer("sender", "sent")),
        activity("Network", 3),
        activity("Process", 1),
        activity("Logon", 0),
        activity("File", 2),
        transfer("approval", "approved", 0, "0"),
    ]
    return room, [record(room, i, text) for i, text in enumerate(texts, 1)]


def test_network_denial_is_not_erased_by_transfer_approval():
    room, refs = scene()
    brief = room.report["incident_brief"]
    assert brief["action"] == "Prompt review"
    group = room.report["deliveries"][0]
    assert group["authority"] == "approved"
    assert set(brief["evidence"]) == set(refs)
    assert room.report["event_questions"][0]["owner"] == "incident_scoping"
    link = group["operation_link"]
    assert [s["evidence"] for s in link["timeline"]] == [
        [refs[5]], [refs[4]], [refs[6]], [refs[3]], [refs[2]], [refs[0]]
    ]
    assert set(link["evidence"]) == set(refs)
    assert link["authorization"] == "denial_record"
    assert room.report["attack_status"] == "unknown"
    for surface in (render(room), browser_review.render("/case", room.report, 8)):
        assert link["summary"] in surface
        for value in ("actor-19", "node-52", "op-AZ841", "store-45"):
            assert value not in surface


@pytest.mark.parametrize("change", [
    dict(op="op-az841"), dict(trace="ab"*16), dict(minute=4),
    dict(account="other-actor"), dict(host="node-53"),
])
def test_same_system_or_time_is_insufficient(change):
    raw = transfer("sender", "sent", change.pop("minute", 3))
    for field, before in (("account", "actor-19"), ("host", "node-52")):
        raw = raw.replace(before, change.pop(field, before))
    room, _ = scene(tagged(raw, **change))
    assert not room.report["deliveries"][0].get("operation_link")
    assert room.report["incident_brief"]["action"] == "Prompt review"


def test_late_dispute_withdraws_combined_claim_only():
    room, _ = scene()
    assert room.report["deliveries"][0]["operation_link"]
    record(room, 1, transfer("receiver", "received", 5, "121"), page="audit")
    assert room.report["deliveries"][0]["state"] == "disputed"
    assert "operation_link" not in room.report["deliveries"][0]
    assert "sender matches a successful" not in render(room)
    assert room.report["incident_brief"]["action"] == "Prompt review"


def test_competing_sender_cannot_borrow_receipt():
    room, _ = scene()
    record(room, 3, tagged(transfer("sender", "sent", key="different-claim")), page="audit")
    assert not any(d.get("operation_link") for d in room.report["deliveries"])


def test_late_network_conflict_keeps_only_independent_delivery():
    room, _ = scene()
    record(room, 4, activity("Network", 3, outcome="Blocked"), page="correction")
    group = room.report["deliveries"][0]
    assert group["state"] == "reported_delivery" and group["authority"] == "approved"
    assert "operation_link" not in group
    assert room.report["incident_brief"]["action"] == "Reconcile sources"
    assert not any(q.get("outcome_change") == "delivery_scope" for q in room.report["event_questions"])


def test_approval_cannot_be_inherited_across_operations():
    room, _ = scene()
    record(room, 2, activity("Network", 3, decision="Yes", op="other-operation"))
    group = room.report["deliveries"][0]
    assert group["authority"] == "approved"
    assert group["operation_link"]["authorization"] == "unknown"
    assert "no matching authorization" in group["operation_link"]["summary"]
    assert not any(q.get("outcome_change") == "delivery_scope" for q in room.report["event_questions"])


def test_receiver_naming_a_different_operation_cannot_complete_chain():
    room, _ = scene()
    record(room, 1, tagged(transfer("receiver", "received", 5), op="other-operation"))
    assert "operation_link" not in room.report["deliveries"][0]
    assert room.report["incident_brief"]["action"] == "Prompt review"
