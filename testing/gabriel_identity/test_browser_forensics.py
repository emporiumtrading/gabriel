"""The room can ask a peer to check an order without exposing the lead's prediction."""
from uuid import uuid4

import pytest

from gabriel.identity import browser_timing as timing, hermes_dispatch
from gabriel.identity.local_investigation import LocalRoom, coordinate
from test_browser_sequences import row
from test_local_investigation import record
from test_investigation_report import render


def propose(packet, cancelled):
    if "design" in packet:
        return dict(earlier=0, later=1, binding=1, seconds=120)
    return "unresolved"


def room_with_records(minute=1, outcome="Observed"):
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    record(room, 1, row("Authentication", 5, trace))
    record(room, 2, row("Process", minute, trace, outcome=outcome))
    return room, trace


@pytest.mark.parametrize(
    "minute,answer,state",
    [
        (1, 1, "observed"),
        (9, 0, "observed"),
        (1, 0, "disagreed"),
        (9, 1, "disagreed"),
        (1, None, "unavailable"),
        (1, True, "unavailable"),
        (1, 2, "clock"),
        (1, 3, "sources"),
    ],
)
def test_blind_challenge(minute, answer, state):
    room, trace = room_with_records(minute)
    seen = []

    def reviewer(packet, cancelled):
        seen.append(timing.validate_forensic(packet))
        return answer

    test = timing.design(room.samples, propose, lambda: False, reviewer)
    assert seen == [
        dict(
            events=["B", "A"] if minute == 1 else ["A", "B"],
            binding="account",
            band="60–300",
        )
    ]
    room.samples[-1]["routing"] = dict(supervision=dict(timing_test=test))
    room.report = coordinate(room.case, room.samples)
    results = room.report["timing_checks"]
    assert results[0]["result"] == "unsupported"
    if state == "observed":
        assert len(results) == 2 and results[1]["result"] == state
        assert (
            results[1]["reviewer"] == "dfir_evidence"
            and results[0]["peer"] == "verified"
        )
        assert results[1]["evidence"] == results[0]["evidence"]
        assert (
            results[1] in room.report["event_questions"]
            and results[0] not in room.report["event_questions"]
        )
        assert "Digital forensics" in render(room)
    else:
        assert len(results) == 1 and results[0]["peer"] == state
        assert results[0] in room.report["event_questions"]
    assert trace not in render(room)
    assert list(timing.replay(room.samples)) == results


def test_incompatible_new_order_withdraws_the_prior_return():
    room, trace = room_with_records(outcome="Blocked")
    test = timing.design(room.samples, propose, lambda: False, lambda *_: 1)
    room.samples[-1]["routing"] = dict(supervision=dict(timing_test=test))
    assert list(timing.replay(room.samples))[1]["result"] == "interrupted"
    record(room, 3, row("Process", 9, trace))
    (check,) = room.report["timing_checks"]
    assert check["peer"] == "withdrawn"
    assert check in room.report["event_questions"]
    assert "Follow-up after" not in render(room)


def test_interleaving_blocks_direction_and_stop_discards_answer():
    room, trace = room_with_records()
    cancelled = False

    def stop(packet, callback):
        nonlocal cancelled
        cancelled = True
        return 1

    assert timing.design(room.samples, propose, lambda: cancelled, stop) is None
    record(room, 3, row("Process", 9, trace))
    test = timing.design(
        room.samples, propose, lambda: False, lambda *_: pytest.fail("two directions")
    )
    assert test["peer"] == "ambiguous" and "revision" not in test


@pytest.mark.parametrize(
    "update",
    [
        dict(events=["authentication", "process"]),
        dict(binding="host"),
        dict(events=["A", "A"]),
        dict(band="300"),
        dict(extra="note"),
    ],
)
def test_never_send_free_text_or_actor_names(update):
    with pytest.raises(ValueError):
        timing.validate_forensic(
            dict(events=["B", "A"], binding="program", band="0–60") | update
        )


def test_queue_stop_and_timeout_cleanup(tmp_path):
    packet = dict(events=["A", "B"], binding="account", band="0–60")
    assert timing.ask_forensic(tmp_path, packet, lambda: False, timeout=0) is None
    assert not list(tmp_path.iterdir())

    def cancel():
        for path in tmp_path.glob("*.forensic"):
            assert hermes_dispatch.read(path) == packet
            hermes_dispatch.publish(path.with_suffix(".advice"), 0)
            return True
        return False

    assert timing.ask_forensic(tmp_path, packet, cancel) is None
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("order", [["A", "B"], ["B", "A"]])
def test_forensic_prompt_has_no_prediction_or_case_names(monkeypatch, order):
    import gabriel_device_review as reviewer

    def answer(model, prompt, *, role):
        assert role == "dfir_evidence"
        left, right = prompt["observations"]
        assert left["content"] == "Event A timestamp: " + (
            "earlier" if order[0] == "A" else "later"
        )
        assert right["content"] == "Event B timestamp: " + (
            "earlier" if order[0] == "B" else "later"
        )
        assert len(prompt["options"]) == 4
        assert all(
            s not in str(prompt)
            for s in ("authentication", "process", "original", "trace", "2026-")
        )
        return 1

    monkeypatch.setattr(reviewer, "decide", answer)
    assert (
        reviewer.forensic(None, dict(events=order, band="60–300", binding="program"))
        == 1
    )
    with pytest.raises(ValueError):
        reviewer.forensic(
            None, dict(events=order, band="60–300", binding="program", trace="no")
        )


def test_failed_model_does_not_fabricate_an_abstention():
    room, _ = room_with_records()

    def no_revision(packet, cancelled):
        return propose(packet, cancelled) if "design" in packet else None

    test = timing.design(
        room.samples,
        no_revision,
        lambda: False,
        lambda *_: pytest.fail("no model decision"),
    )
    assert test["followup"] == "unavailable" and "peer" not in test


@pytest.mark.parametrize(
    "answer,expected",
    [(0, "verified"), (1, "disagreed"), (3, "sources"), (None, "unavailable")],
)
def test_two_failed_guesses_receive_one_blind_review(answer, expected):
    room, trace = room_with_records(9, "Blocked")
    calls = []

    def supervisor(packet, cancelled):
        if "design" in packet:
            return dict(earlier=0, later=1, binding=1, seconds=1)
        return dict(earlier=1, later=0, binding=1, seconds=300)

    def peer(packet, cancelled):
        calls.append(packet)
        return answer

    test = timing.design(room.samples, supervisor, lambda: False, peer)
    assert calls == [dict(events=["A", "B"], binding="account", band="60–300")]
    room.samples[-1]["routing"] = dict(supervision=dict(timing_test=test))
    room.report = coordinate(room.case, room.samples)
    checks = room.report["timing_checks"]
    assert [x["result"] for x in checks[:2]] == ["unsupported", "unsupported"]
    assert checks[1]["peer"] == expected
    assert timing.open_questions(checks) == [checks[-1]]
    assert trace not in render(room)
    if expected == "verified":
        assert len(checks) == 3 and checks[-1]["reviewer"] == "dfir_evidence"
        assert checks[-1]["result"] == "interrupted"
        record(room, 3, row("Process", 3, trace))
        assert all("reviewer" not in x for x in room.report["timing_checks"])
    else:
        assert len(checks) == 2
    assert len(calls) == 1
    room.close()
