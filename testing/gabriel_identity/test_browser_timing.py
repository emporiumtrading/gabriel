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
        if "revise" in packet:
            assert expected == "unsupported"
            return None
        assert packet["timing"] == expected and lead in packet["pending"]
        return lead

    monkeypatch.setattr(hermes_dispatch, "request", request)
    plan = room.plan(room.case, [], **values)
    assert plan["lead"] == lead and len(packets) == 2 + int(expected == "unsupported")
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


@pytest.mark.parametrize(
    "minute,window,band,reverse,outcome,state",
    [
        (4, 900, "0–60", True, "Observed", "observed"),
        (1, 900, "60–300", True, "Blocked", "interrupted"),
        (9, 60, "60–300", False, "Observed", "observed"),
        (15, 120, "300–900", False, "Observed", "observed"),
        (9, 60, "60–300", True, "Observed", "unsupported"),
    ],
)
def test_failed_prediction_can_change_lead_and_replay(
    monkeypatch, minute, window, band, reverse, outcome, state
):
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    first = record(room, 1, row("Logon", 5, trace))
    values = capture(room, trace, minute, outcome)
    original = dict(earlier=0, later=1, binding=1, seconds=window)
    calls = []

    def request(root, packet, cancelled):
        calls.append(hermes_dispatch.validated(packet))
        if "design" in packet:
            return original
        if "revise" in packet:
            assert packet == dict(
                revise=calls[0]["design"], original=original, band=band
            )
            return browser_timing.revision_options(packet["revise"], original, band)[
                -1 if reverse else 0
            ]
        assert packet["timing"] == state
        lead = {
            "observed": "identity_access",
            "unsupported": "dfir_evidence",
            "interrupted": "threat_hunting",
        }[state]
        assert lead in packet["pending"]
        return lead

    monkeypatch.setattr(hermes_dispatch, "request", request)
    decision = room.plan(room.case, [], **values)
    assert len(calls) == 3 and decision["timing_test"]["plan"] == original
    values["orientation"]["supervision"] = decision
    room.record(room.case, **values)
    prior, revised = room.report["timing_checks"]
    assert prior["result"] == "unsupported" and revised["result"] == state
    assert revised["revision"] and prior["summary"] != revised["summary"]
    assert revised in room.report["event_questions"]
    assert prior not in room.report["event_questions"]
    assert set(revised["evidence"]) == {first, values["evidence"]}
    assert render(room).index(prior["summary"]) < render(room).index(revised["summary"])
    assert (
        coordinate(room.case, room.samples)["timing_checks"] == [prior, revised]
        and len(calls) == 3
    )
    assert trace not in json.dumps(calls)
    record(room, 3, row("Network", minute, trace, account="different-account"))
    assert not room.report["timing_checks"]


def test_revision_cannot_expand_scope_or_smuggle_identifiers():
    menu = [["file", [1]], ["network", [1]], ["process", [1]]]
    plan = dict(earlier=0, later=1, binding=1, seconds=900)
    packet = dict(revise=menu, original=plan, band="0–60")
    for update in (
        dict(band="9:40"),
        dict(band=0),
        dict(identifier="someone"),
        dict(original=dict(plan, earlier=True)),
    ):
        with pytest.raises(ValueError):
            hermes_dispatch.validated(packet | update)
    for invalid in (
        plan,
        dict(plan, later=2),
        dict(plan, earlier=1, later=0, seconds=300),
        dict(plan, seconds=True),
    ):
        with pytest.raises(ValueError):
            browser_timing.validate_revision(menu, plan, "0–60", invalid)


def test_stop_while_revising_discards_both_plans():
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    record(room, 1, row("Network", 1, trace))
    record(room, 2, row("File", 4, trace))
    stopped = False

    def request(packet, cancelled):
        nonlocal stopped
        if "design" in packet:
            return dict(earlier=0, later=1, binding=1, seconds=900)
        stopped = True
        return dict(earlier=1, later=0, binding=1, seconds=300)

    assert (
        browser_timing.design(room.samples, request, lambda: stopped) is None
        and stopped
    )


@pytest.mark.parametrize(
    "reply,status", [(None, "unavailable"), ("unresolved", "unresolved")]
)
def test_no_synthetic_result_when_the_model_abstains_or_fails(reply, status):
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    record(room, 1, row("Network", 1, trace))
    record(room, 2, row("File", 4, trace))

    def request(packet, cancelled):
        if "design" in packet:
            return dict(earlier=0, later=1, binding=1, seconds=900)
        return reply

    test = browser_timing.design(room.samples, request, lambda: False)
    room.samples[-1]["routing"] = dict(supervision=dict(timing_test=test))
    (check,) = browser_timing.replay(room.samples)
    assert check["result"] == "unsupported" and check["followup"] == status
    assert ("left this comparison open" in check["summary"]) == (reply == "unresolved")


@pytest.mark.parametrize(
    "seconds,band",
    [
        (1, "0–60"),
        (60, "0–60"),
        (61, "60–300"),
        (300, "60–300"),
        (301, "300–900"),
        (900, "300–900"),
    ],
)
def test_separation_is_bound_to_the_actual_label_on_a_distinct_tab(seconds, band):
    from datetime import datetime, timedelta, timezone

    base = datetime(2026, 1, 1, tzinfo=timezone.utc)

    def event(category, offset, account="a"):
        return dict(
            time=(base + timedelta(seconds=offset)).isoformat(),
            category=category,
            subjects=dict(account=account),
            outcome="observed",
        )

    rows = [
        ("a", "1", event("network", 0)),
        ("b", "2", event("file", seconds)),
        ("a", "3", event("file", 1)),
        ("b", "4", event("file", 1, "other")),
    ]
    test = dict(
        menu=[["file", [1]], ["network", [1]]],
        plan=dict(earlier=0, later=1, binding=1, seconds=900),
    )
    check = browser_timing.measure(test, rows)
    assert check["result"] == "unsupported" and check["band"] == band
    assert "4" not in check["evidence"]


def ledger(*entries):
    header = entries[0].splitlines()[0]
    return "\n".join([header, *(entry.splitlines()[1] for entry in entries)])


@pytest.mark.parametrize(
    "binding,value", [("TraceId", "a1" * 16), ("Logon ID", "0x81ab")]
)
def test_ledger_orders_only_the_matching_session_and_replays(
    monkeypatch, binding, value
):
    from gabriel.identity import browser_review

    def event(kind, minute, **kwargs):
        return row(kind, minute, value, key=binding, **kwargs)

    def propose(root, packet, cancelled):
        hermes_dispatch.validated(packet)
        if "design" in packet:
            assert packet == dict(
                design=[["file", [1]], ["process", [1]]], pairs=[[0, 1, 1]]
            )
            return dict(earlier=1, later=0, binding=1, seconds=300)
        return packet["options"][0]

    monkeypatch.setattr(hermes_dispatch, "request", propose)
    room = LocalRoom(uuid4())
    args = capture(room, uuid4().hex, 0, "Observed")
    args["content"] = ledger(
        event("File", 8, outcome="Blocked"),
        event("Network", 6, host="remote-71"),
        event("Process", 4),
        event("Process", 4),
    )
    plan = room.plan(room.case, [], **args)
    assert plan["timing_test"]["single_tab"]
    args["orientation"]["supervision"] = plan
    room.record(room.case, **args)
    ref = args["evidence"]
    report = room.read(room.case, [ref])
    (check,) = report["timing_checks"]
    assert check["result"] == "interrupted" and check["evidence"] == [ref]
    (group,) = report["incident_brief"]["sequences"]
    assert group["single_tab"] and "witnesses" not in group
    assert [step["activity_rows"] for step in group["steps"]] == [
        {ref: [3, 4]},
        {ref: [1]},
    ]
    assert report["attack_status"] == "unknown"
    assert not report["comparisons"]
    for output in (render(room), browser_review.render("/case", report, 1)):
        assert "One tab only" in output and "Validated activity rows 3, 4" in output
        assert "Validated activity rows 2" not in output
        assert value not in output and "staff-08" not in output
    assert coordinate(room.case, room.samples)["timing_checks"] == [check]

    # A second tab changes the available comparison. Never promote an old
    # one-source test to an independently verified prediction.
    record(room, 7, event("Network", 11))
    assert not room.report["timing_checks"]
    assert "single_tab" not in room.report["incident_brief"]["sequences"][0]
    room.close()


@pytest.mark.parametrize("change", ["account", "time", "duration", "result"])
def test_single_console_withholds_conflicting_order(change):
    room = LocalRoom(uuid4())
    end = row("Network", 8)
    content = ledger(
        row("Process", 3),
        end,
        {
            "account": row("File", 6, account="other-32"),
            "time": row("File", 3),
            "duration": row("File", 37),
            "result": row("Network", 8, outcome="Blocked"),
        }[change],
    )
    record(room, 1, content)
    assert not list(browser_timing.streams(room.samples))
    assert room.report["incident_brief"]["action"] == "Reconcile sources"
    assert not room.report["incident_brief"]["sequences"][0]["steps"]
    assert not room.report["comparisons"]
    room.close()


def test_one_console_needs_identity_and_session_not_just_similar_labels():
    for content in [
        ledger(row("Process", 1), row("File", 2))
        .replace("\tAccountName", "")
        .replace("\tstaff-08", ""),
        ledger(
            *[
                row(k, i, "job.exe", key="ProcessName")
                for i, k in enumerate(["Login", "Process", "File"])
            ]
        ),
        ledger(row("Process", 1), row("File", 2, trace=uuid4().hex)),
    ]:
        room = LocalRoom(uuid4())
        record(room, 1, content)
        assert not room.report["incident_brief"]
        assert not list(browser_timing.streams(room.samples))
        room.close()


def test_later_success_does_not_erase_an_interruption_in_the_same_window():
    room = LocalRoom(uuid4())
    record(
        room,
        1,
        ledger(
            row("Process", 1, outcome="Blocked"),
            row("Process", 2, outcome="Success"),
            row("Network", 3, outcome="Observed"),
        ),
    )
    _, menu, rows = next(browser_timing.streams(room.samples))
    test = dict(
        menu=menu,
        single_tab=True,
        plan=dict(earlier=1, later=0, binding=1, seconds=120),
    )
    assert browser_timing.measure(test, rows)["result"] == "interrupted"
    test["plan"]["seconds"] = 60
    assert browser_timing.measure(test, rows)["result"] == "observed"
    room.close()
