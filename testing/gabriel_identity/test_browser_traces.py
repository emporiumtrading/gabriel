"""Explicit reported relationships across systems, including late counterevidence."""
import json
from uuid import uuid4
import pytest
from gabriel.identity import hermes_dispatch
from gabriel.identity.local_investigation import LocalRoom, coordinate
from test_local_investigation import record
from test_investigation_report import render


def span(
    trace,
    index,
    parent,
    minute,
    kind="Process",
    outcome="Observed",
    actor="job-42",
    host=None,
):
    return (
        "\t\tHostname\tTimestamp\tAccount\tCategory\tOutcome\tTraceId\tSpanId\tParentSpanId\n\t"
        + "\t".join(
            [
                host or f"node-{index}",
                f"2026-01-01T07:{minute:02d}:00Z",
                actor,
                kind,
                outcome,
                trace,
                f"{index:016x}",
                f"{parent:016x}" if parent else "root",
            ]
        )
    )


def test_forked_trace_recovered_after_missing_parent_and_withdrawn_on_conflict():
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    last = record(room, 1, span(trace, 4, 2, 8, "Network"))
    record(room, 2, span(trace, 3, 1, 6, "File"))
    first = record(room, 3, span(trace, 1, 0, 1, "Authentication", "Success"))
    assert room.report["traces"][0]["state"] == "incomplete"
    assert room.report["event_questions"][0]["owner"] == "telemetry_health"
    second = record(room, 4, span(trace, 2, 1, 3))
    (group,) = room.report["traces"]
    assert group["state"] == "linked"
    assert [s["parent"] for s in group["steps"]] == [None, 1, 1, 2]
    assert [s["evidence"] for s in group["steps"]][::3] == [[first], [last]]
    assert group["steps"][1]["evidence"] == [second]
    assert room.report["incident_brief"]["action"] == "Review cross-system trace"
    assert room.report["attack_status"] == "unknown"
    assert coordinate(room.case, room.samples)["traces"] == [group]
    report = render(room)
    assert "4. from step 2 · Host 1" in report and "network (observed) [1]" in report
    for text in (trace, "node-", "job-42", "0000000000000002"):
        assert text not in report and text not in json.dumps(room.report)
    record(room, 5, span(trace, 2, 1, 3, outcome="Blocked"))
    assert room.report["incident_brief"]["action"] == "Reconcile sources"
    assert not room.report["traces"][0]["steps"] and "from step" not in render(room)


@pytest.mark.parametrize(
    "parent,minute,actor,outcome,expected",
    [
        (1, 4, "job-42", "Blocked", "interrupted"),
        (1, 4, "job-47", "Success", "identity_change"),
        (3, 3, "job-42", "Observed", "incomplete"),
        (0, 4, "job-42", "Success", "disputed"),
        (1, 1, "job-42", "Success", "disputed"),
        (1, 2, "job-42", "Observed", "disputed"),
        (2, 3, "job-42", "Observed", "disputed"),
        (1, 20, "job-42", "Observed", "disputed"),
    ],
)
def test_edge_semantics(parent, minute, actor, outcome, expected):
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    record(room, 1, span(trace, 1, 0, 2))
    record(room, 2, span(trace, 2, parent, minute, actor=actor, outcome=outcome))
    (group,) = room.report["traces"]
    assert group["state"] == expected
    assert bool(group["steps"]) == (expected in {"interrupted", "identity_change"})
    assert room.report["attack_status"] == "unknown"


def test_duplicate_sources_do_not_multiply_nodes_or_bridge_traces():
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    root = span(trace, 1, 0, 1)
    record(room, 1, root)
    record(room, 2, root)
    record(room, 3, span(uuid4().hex, 2, 1, 4))
    assert {x["state"] for x in room.report["traces"]} == {"incomplete", "local"}
    record(room, 4, span(trace, 2, 1, 4))
    match = next(x for x in room.report["traces"] if x["state"] == "linked")
    assert len(match["steps"]) == 2 and len(match["steps"][0]["evidence"]) == 2


@pytest.mark.parametrize(
    "bad", ["0000000000000000", "unknown", "abc", "xyzxyzxyzxyzxyzx"]
)
def test_malformed_claim_never_establishes_a_path(bad):
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    record(room, 1, span(trace, 1, 0, 1))
    record(room, 2, span(trace, 2, 1, 3))
    record(room, 3, span(trace, 3, 2, 7).replace("0000000000000003", bad))
    assert room.report["traces"][0]["state"] == "incomplete"
    assert "from step" not in render(room)


def test_blocked_parent_and_tied_siblings():
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    record(room, 1, span(trace, 1, 0, 1))
    record(room, 2, span(trace, 2, 1, 2, "Network", "Blocked"))
    record(room, 3, span(trace, 3, 1, 2, "File"))
    assert [s["parent"] for s in room.report["traces"][0]["steps"]] == [None, 1, 1]
    record(room, 4, span(trace, 4, 2, 3))
    assert room.report["traces"][0]["state"] == "disputed"


def test_supervisor_sees_only_a_typed_domain(monkeypatch):
    from test_browser_timing import capture

    trace = uuid4().hex
    room = LocalRoom(uuid4())
    record(room, 1, span(trace, 1, 0, 1))
    values = capture(room, trace, 4, "Observed")
    values["content"] = span(trace, 2, 1, 4, actor="shift-19")
    packets = []

    def select(root, packet, cancelled):
        packets.append(hermes_dispatch.validated(packet))
        return "identity_access"

    monkeypatch.setattr(hermes_dispatch, "request", select)
    result = room.plan(room.case, [], **values)
    assert result["lead"] == "identity_access"
    assert packets[0]["trace_state"] == "identity_change"
    assert "identity_access" in packets[0]["pending"]
    assert not any(x in str(packets) for x in (trace, "node-", "shift-19"))
    with pytest.raises(ValueError):
        hermes_dispatch.validated(dict(packets[0], trace_state="untrusted"))


def test_malformed_records_only_suppress_identifiable_affected_trace():
    room = LocalRoom(uuid4())
    a, b = uuid4().hex, uuid4().hex
    record(room, 1, span(a, 1, 0, 1))
    record(room, 2, span(a, 2, 1, 2))
    bad = span(b, 3, 2, 3).replace("0000000000000003", "invalid")
    record(room, 3, bad)
    for i in range(4, 7):
        assert [g["state"] for g in room.report["traces"]] == ["incomplete", "linked"]
        assert b not in render(room)
        record(room, i, span(b, i - 3, i - 4, i))
    assert [g["state"] for g in room.report["traces"]] == ["incomplete", "linked"]
    record(room, 7, bad.replace(b, "invalid"))
    assert all(g["state"] == "incomplete" for g in room.report["traces"])
    assert "from step" not in render(room)
