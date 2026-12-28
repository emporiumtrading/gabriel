"""Verify blind proposal, measured return, evidence binding and deterministic replay."""
import json
from uuid import uuid4

import pytest
from gabriel.identity import browser_timing, hermes_dispatch
from gabriel.identity.local_investigation import LocalRoom, coordinate
from test_local_investigation import record
from test_browser_sequences import row
from test_investigation_report import render


def capture(room, trace, minute, outcome):
    base = "https://other.invalid/"
    return dict(
        lease="tab-two",
        evidence=str(uuid4()),
        digest="a" * 64,
        when="2026-01-02T00:00:00Z",
        content=row("Network", minute, trace, outcome=outcome),
        orientation=dict(
            source_url=base + "security",
            reported_page_candidates=["audit", "evidence", "traffic"],
            read_only_candidates=[base + x for x in ["audit", "evidence", "traffic"]],
            read_only_candidate_count=3,
        ),
        survey=dict(title="Events", headings=[]),
    )


@pytest.mark.parametrize(
    "minute,outcome,expected,lead",
    [
        (7, "Observed", "observed", "identity_access"),
        (7, "Blocked", "interrupted", "threat_hunting"),
        (8, "Observed", "unsupported", "dfir_evidence"),
        (2, "Observed", "unsupported", "dfir_evidence"),
    ],
)
def test_propose_before_measuring_and_retract(
    monkeypatch, minute, outcome, expected, lead
):
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    first = record(room, 1, row("Logon", 5, trace))
    values = capture(room, trace, minute, outcome)
    packets = []

    def request(root, packet, cancelled):
        assert not cancelled()
        packets.append(hermes_dispatch.validated(packet))
        if "design" in packet:
            assert packet == {
                "design": [["authentication", [1]], ["network", [1]]],
                "pairs": [[0, 1, 1]],
            }
            return dict(earlier=0, later=1, binding=1, seconds=120)
        assert packet["timing"] == expected and lead in packet["pending"]
        return lead

    monkeypatch.setattr(hermes_dispatch, "request", request)
    plan = room.plan(room.case, [], **values)
    assert plan["lead"] == lead and len(packets) == 2
    values["orientation"]["supervision"] = plan
    room.record(room.case, **values)
    (check,) = room.report["timing_checks"]
    assert check["result"] == expected and set(check["evidence"]) == {
        first,
        values["evidence"],
    }
    assert check["summary"] in render(room)
    assert coordinate(room.case, room.samples)["timing_checks"] == [check]
    for raw in (trace, "desk-44", "staff-08", plan["timing_test"]["stream"]):
        assert raw not in json.dumps([packets, room.report])
    record(room, 3, row("Network", minute, trace, account="other-55"))
    assert not room.report["timing_checks"] and check["summary"] not in render(room)


def test_suppress_stale_test(monkeypatch):
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    record(room, 1, row("Logon", 5, trace))

    def request(root, packet, cancelled):
        if "design" in packet:
            record(room, 3, row("File", 6, trace))
            assert cancelled()
            return dict(earlier=0, later=1, binding=1, seconds=120)
        return packet["options"][0]

    monkeypatch.setattr(hermes_dispatch, "request", request)
    assert "timing_test" not in room.plan(
        room.case, [], **capture(room, trace, 7, "Observed")
    )


@pytest.mark.parametrize(
    "change",
    [
        {"binding": 0},
        {"seconds": 901},
        {"earlier": -1},
        {"later": False},
        {"earlier": 1},
        {"tool": "other"},
    ],
)
def test_no_arbitrary_proposals(change):
    plan = dict(earlier=0, later=1, binding=1, seconds=90)
    with pytest.raises(ValueError):
        browser_timing.validate_plan([["file", [1]], ["network", [1]]], plan | change)
    with pytest.raises(ValueError):
        hermes_dispatch.validated({"design": [["untrusted", [1]], ["file", [1]]]})


def test_repeat_does_not_generate_a_second_direction_or_count():
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    record(room, 1, row("File", 3, trace))
    record(room, 2, row("Process", 5, trace))

    def propose(packet, cancelled):
        return dict(earlier=0, later=1, binding=1, seconds=120)

    test = browser_timing.design(room.samples, propose, lambda: False)
    room.samples[1]["routing"] = dict(supervision=dict(timing_test=test))
    record(room, 3, row("File", 3, trace))
    assert (
        browser_timing.design(
            room.samples, lambda *_: pytest.fail("duplicate"), lambda: False
        )
        is None
    )
    assert len(room.report["timing_checks"]) == 1
    record(room, 4, row("Authentication", 2, trace))

    def check_menu(packet, cancelled):
        assert packet["pairs"] == [[0, 1, 1], [0, 2, 1]]
        return dict(earlier=0, later=1, binding=1, seconds=80)

    assert browser_timing.design(room.samples, check_menu, lambda: False)


def test_stop_during_design_does_not_publish(monkeypatch):
    from gabriel.identity.service import AccessDenied

    room = LocalRoom(uuid4())
    trace = uuid4().hex
    record(room, 1, row("Logon", 5, trace))

    def stop(root, packet, cancelled):
        room.close()
        assert cancelled()
        return dict(earlier=0, later=1, binding=1, seconds=120)

    monkeypatch.setattr(hermes_dispatch, "request", stop)
    with room.publication, pytest.raises(AccessDenied):
        room.plan(room.case, [], **capture(room, trace, 7, "Observed"))
    assert not room.samples and not room.decisions


def test_invalid_pair_and_bad_frame_rejected():
    menu = [["file", [1]], ["network", [1]], ["process", [1]]]
    with pytest.raises(ValueError):
        browser_timing.allowed(
            menu, [[0, 2, 1]], dict(earlier=0, later=1, binding=1, seconds=60)
        )
    for pairs in (None, [], [[1, 0, 1]], [[0, 1, 0]], [[0, 1, 1, "data"]]):
        with pytest.raises(ValueError):
            hermes_dispatch.validated(dict(design=menu, pairs=pairs))
