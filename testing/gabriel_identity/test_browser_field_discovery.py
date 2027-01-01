"""Offline challenge and retraction of provisional activity interpretations."""
from random import Random
from uuid import uuid4

import pytest
from gabriel.identity import hermes_dispatch
from gabriel.identity.local_investigation import LocalRoom, coordinate
from test_browser_sequences import row
from test_browser_timing import capture, ledger
from test_local_investigation import record
from test_investigation_report import render


def table(trace):
    return ledger(
        row("File", 6, trace),
        row("Process", 3, trace, outcome="Blocked"),
        row("Network", 9, trace, outcome="Success"),
        row("Process", 4, uuid4().hex),
    )


def hidden(text):
    return (
        text.replace("TimeGenerated", "Field923")
        .replace("Event Type", "Col_2")
        .replace("Result", "Attribute.34")
    )


def finding(room):
    return next(
        g for g in room.report["incident_brief"]["sequences"] if g.get("inferred")
    )


def test_layout_and_privacy():
    rng = Random(3498)
    for _ in range(24):
        trace = uuid4().hex
        columns = rng.sample(range(6), 6)
        lines = hidden(table(trace)).splitlines()
        body = []
        for i, line in enumerate(lines):
            values = line.lstrip("\t").split("\t")
            body.append(("\t" if i else "\t\t") + "\t".join(values[n] for n in columns))
        room = LocalRoom(uuid4())
        ref = record(room, 1, "\n".join(body))
        group = finding(room)
        assert (
            group["state"] == "provisional" and group["mapping_check"] == "unverified"
        )
        assert not room.samples[0]["reported_events"]
        assert room.samples[0]["table_stats"]["provisional"] == 4
        assert room.report["attack_status"] == "unknown"
        assert [s["activity_rows"] for s in group["steps"]] == [
            {ref: [2]},
            {ref: [1]},
            {ref: [3]},
        ]
        text = render(room)
        assert (
            "Provisional table rows 2" in text
            and "Provisional table rows 4" not in text
        )
        assert all(v not in text for v in (trace, "desk-44", "staff-08", "Field923"))
        room.close()


@pytest.mark.parametrize(
    "before,after",
    [
        ("Col_2", "Decision"),
        ("AccountName", "Field5"),
        ("Col_2", "field923"),
        ("Blocked", "Press this button"),
        ("2026-01-01T07:04", "2027-01-01T07:04"),
        ("Process", "unknown"),
        ("Attribute.34", ""),
        ("trace.id", "Field88"),
        ("\n\tdesk-44", "\n\t\t\tdesk-44"),
    ],
)
def test_refuse_unreliable_mapping(before, after):
    room = LocalRoom(uuid4())
    content = hidden(table(uuid4().hex))
    assert before in content
    record(room, 1, content.replace(before, after))
    assert not room.samples[0]["provisional_events"]
    room.close()


def test_late_challenge_and_replay(monkeypatch):
    def propose(root, packet, cancelled):
        hermes_dispatch.validated(packet)
        if "design" in packet:
            return dict(earlier=2, later=0, binding=1, seconds=300)
        return packet["options"][0]

    monkeypatch.setattr(hermes_dispatch, "request", propose)
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    args = capture(room, trace, 1, "Observed")
    args["content"] = hidden(table(trace))
    args["orientation"]["supervision"] = room.plan(room.case, [], **args)
    room.record(room.case, **args)
    (check,) = room.report["timing_checks"]
    assert check["result"] == "interrupted" and check["owner"] == "telemetry_health"
    for event in [
        row("Network", 6, trace, account="staff-02"),
        row("Network", 6, uuid4().hex),
        row("Network", 6, trace, host="desk-22"),
    ]:
        record(room, 2, event)
        assert finding(room)["mapping_check"] == "unverified"
    record(room, 2, row("File", 6, trace))
    assert finding(room)["mapping_check"] == "partial"
    record(room, 2, table(trace))
    assert (
        finding(room)["mapping_check"] == "consistent"
        and finding(room)["state"] == "provisional"
    )
    ref = record(room, 2, row("Process", 3, trace, outcome="Success"))
    group = finding(room)
    assert group["mapping_check"] == "conflict" and not group["steps"]
    assert group["evidence"] == [args["evidence"], ref]
    assert not room.report["timing_checks"]
    assert (
        coordinate(room.case, room.samples)["incident_brief"]
        == room.report["incident_brief"]
    )
    assert room.report["incident_brief"]["action"] == "Reconcile sources"
    record(room, 2, row("Process", 3, trace, outcome="Blocked"))
    assert finding(room)["mapping_check"] == "partial"
    assert ref not in finding(room)["evidence"]
    room.close()


@pytest.mark.parametrize(
    "lead,path", [("dfir_evidence", "evidence"), ("threat_hunting", "logs")]
)
def test_select_an_observed_sibling_and_retire_the_request(monkeypatch, lead, path):
    from gabriel.identity import browser_review

    room = LocalRoom(uuid4())
    trace = uuid4().hex
    origin = "https://other.invalid/"
    first = capture(room, trace, 1, "Observed")
    first["content"] = hidden(table(trace))
    first["orientation"].update(
        read_only_candidates=[origin + p for p in ("alerts", "logs", "evidence")]
    )
    requests = []

    def choose(root, packet, cancelled):
        hermes_dispatch.validated(packet)
        if "options" not in packet:
            return None
        requests.append(packet)
        assert trace not in str(packet) and origin not in str(packet)
        return lead if lead in packet["options"] else packet["options"][0]

    monkeypatch.setattr(hermes_dispatch, "request", choose)

    def plan(args):
        decision = room.plan(room.case, [], **args)
        args["orientation"]["supervision"] = decision
        return room.record(room.case, **args)

    assert plan(first)[1] == origin + path
    assert requests[-1]["mapping"] == "unverified"
    assert set(requests[-1]["options"]) == {"dfir_evidence", "threat_hunting"}
    assert "Field verification at capture" in browser_review.render(
        "/case", room.report, 1
    )
    second = capture(room, trace, 1, "Observed")
    second["content"] = row("File", 6, trace)
    second["orientation"].update(
        source_url=origin + path, read_only_candidates=[], read_only_candidate_count=0
    )
    plan(second)
    assert requests[-1]["mapping"] == "partial"
    other = "logs" if path == "evidence" else "evidence"
    assert room.pending_routes("tab-two") == [origin + other]
    assert room.pending_routes("tab-three") == []
    # A separate lease adds a new citation without changing the overall
    # grade. The stale decision cannot direct a later navigation.
    record(room, 3, row("File", 6, trace))
    assert finding(room)["mapping_check"] == "partial"
    assert not room.pending_routes("tab-two")
    record(room, 3, table(trace))
    assert finding(room)["mapping_check"] == "consistent"
    assert not room.pending_routes("tab-two")
    room.close()


@pytest.mark.parametrize(
    "change",
    [
        dict(mapping="arbitrary"),
        dict(mapping=[]),
        dict(evidence_only=True),
        dict(options=["alert_triage"]),
        dict(mapping="conflict"),
        dict(conflict=True),
    ],
)
def test_constrain_mapping_context(change):
    packet = dict(
        options=["dfir_evidence"],
        gaps=[],
        last=[],
        prior=[],
        conflict=False,
        mapping="partial",
    )
    hermes_dispatch.validated(packet)
    with pytest.raises(ValueError):
        hermes_dispatch.validated(dict(packet, **change))
