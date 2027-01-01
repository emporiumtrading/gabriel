"""A historical request must earn fresh local support before it can guide a visit."""
from types import SimpleNamespace
from uuid import uuid4
import pytest
from gabriel.identity import browser_review, device_review, hermes_dispatch, investigation_report
from gabriel.identity.local_investigation import LocalRoom
from test_device_review import navigation


def alert(host, alarm="alarm-201", state="open"):
    return f"\t\tHost\tAlert ID\tSeverity\tState\n\t{host}\t{alarm}\thigh\t{state}"


def exposure(host):
    return f"\t\tHost\tSeverity\tReachable\tMitigated\n\t{host}\tHigh\tYes\tNo"


def memories(room, monkeypatch, enabled=True):
    rows = [dict(s, source_label="old") for s in room.samples]
    conn = SimpleNamespace(execute=lambda *args: SimpleNamespace(fetchall=lambda: rows))
    monkeypatch.setattr(browser_review, "read_view", lambda *args: args[-1])
    recovered = []
    browser_review.previous_gaps(None, conn, SimpleNamespace(organization_id=uuid4()),
                                 room.case, "new", pending=[] if enabled else None, referrals=recovered)
    return recovered


def planned(room, view, hints=()):
    view["orientation"]["supervision"] = room.plan(
        room.case, [], pending=["exposure_vulnerability"], referrals=hints, **view
    )
    return room.record(room.case, **view)


@pytest.mark.parametrize("mode", [
    "resume", "answered", "other_host", "other_alert", "resolved",
    "withdrawn", "disabled", "other_case", "missing_source", "unsupported",
    "fresh_answer", "racing_update", "withdraw_after_plan", "sibling", "answered_elsewhere",
])
def test_restart(monkeypatch, tmp_path, mode):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    calls = []
    rooms = []

    def choose(root, packet, cancelled):
        calls.append(hermes_dispatch.validated(packet))
        if len(rooms) == 2 and mode == "racing_update":
            rooms[-1].record(case, **navigation(1, "alerts", "No remaining evidence"))
        return "identity_access" if "identity_access" in packet["options"] else None

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    case = uuid4()
    host = "unit-" + uuid4().hex[:8]
    room = LocalRoom(case)
    rooms.append(room)
    first = navigation(1, "alerts", alert(host))
    room.record(case, **first)
    device_review.publish(room.reviews.pending["alert_triage"][0].with_suffix(".advice"), 0)
    start = navigation(2, "overview", links=["audit", "assets"])
    assert planned(room, start)[1].endswith("/assets")
    room.authorize(2, "https://desk.invalid/assets")
    room.record(case, **navigation(2, "assets", exposure(host if mode == "answered" else "other-82")))
    if mode == "withdrawn":
        room.record(case, **navigation(1, "alerts", "Overview"))
    if mode == "unsupported":
        start["orientation"]["supervision"]["specialist_question"]["recipient"] = "identity_access"
    hints = memories(room, monkeypatch, mode != "disabled")
    room.close()
    assert bool(hints) == (mode not in {"answered", "withdrawn", "disabled", "unsupported"})
    calls.clear()
    fresh = LocalRoom(uuid4() if mode == "other_case" else case)
    rooms.append(fresh)
    current = navigation(1, "alerts", alert(
        "different-81" if mode == "other_host" else host,
        "alarm-201" if mode != "other_alert" else "alarm-222",
        "resolved" if mode == "resolved" else "open",
    ))
    if mode != "missing_source":
        fresh.record(fresh.case, **current)
    if mode == "fresh_answer":
        fresh.record(case, **navigation(3, "assets", exposure(host)))
    desk = navigation(2, "overview", links=["audit", "assets"])
    if mode == "withdraw_after_plan":
        decision = fresh.plan(case, [], referrals=hints, **desk)
        assert decision["resumed_referral"]
        desk["orientation"]["supervision"] = decision
        fresh.record(case, **navigation(1, "alerts", "No remaining evidence"))
        fresh.record(case, **desk)
        assert not fresh.followups and "resumed_referral" not in str(fresh.report)
        fresh.close()
        return
    links = planned(fresh, desk, hints)
    decision = desk["orientation"]["supervision"]
    assert bool(decision.get("resumed_referral")) == (mode in {"resume", "sibling", "answered_elsewhere"})
    if mode in {"sibling", "answered_elsewhere"}:
        if mode == "answered_elsewhere":
            fresh.record(case, **navigation(3, "assets", exposure(host)))
        sibling = navigation(4, "overview", links=["audit", "exposure"])
        planned(fresh, sibling, hints)
        plan = sibling["orientation"]["supervision"]
        assert bool(plan.get("resumed_referral")) == (mode == "sibling")
        assert bool(calls[-1].get("question")) == (mode == "sibling")
    assert first["evidence"] not in str(calls) and host not in str(calls)
    if mode == "resume":
        assert links[1].endswith("/assets")
        assert calls[-1]["question"] == device_review.QUESTIONS["alert_triage"][0]
        assert "referral_basis" not in str(fresh.report)
        for text in (browser_review.render("/case", fresh.report, 2),
                     investigation_report.build(fresh.run_id, fresh.samples, fresh.report, 2)):
            assert "Resumed from prior case evidence" in text
            assert first["evidence"] not in text
        fresh.authorize(2, links[1])
        fresh.record(fresh.case, **navigation(2, "assets", exposure(host)))
        q = next(iter(fresh.followups.values()))
        assert q["checks"] and q["evidence"] == [current["evidence"]]
        assert not memories(fresh, monkeypatch)
    fresh.close()


@pytest.mark.parametrize("prefix", ["", "view-"])
def test_rebind_on_first_view_with_opaque_routes(tmp_path, monkeypatch, prefix):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    prior = LocalRoom(uuid4())
    source = navigation(1, "alerts", alert("station-003"))
    prior.record(prior.case, **source)
    device_review.publish(prior.reviews.pending["alert_triage"][0].with_suffix(".advice"), 0)
    planned(prior, navigation(2, "overview", links=["assets"]))
    prior.record(prior.case, **navigation(2, "assets", exposure("station-009")))
    hints = memories(prior, monkeypatch)
    assert hints
    fresh = LocalRoom(prior.case)
    prior.close()
    routes = {"https://new-desk.invalid/docs/" + prefix + uuid4().hex[:9]: role
              for role in ("identity_access", "exposure_vulnerability", "recovery_learning")}
    view = navigation(3, "overview", alert("station-003"))
    view["when"] = "2026-01-03T00:00:00Z"
    view["orientation"].update(source_url="https://new-desk.invalid/overview",
                               read_only_candidates=list(routes), candidate_roles=routes,
                               read_only_candidate_count=len(routes))
    calls = []
    monkeypatch.setattr(hermes_dispatch, "request", lambda _, p, c: calls.append(p))
    decision = fresh.plan(fresh.case, [], referrals=hints, **view)
    assert bool(decision.get("resumed_referral")) == bool(prefix)
    assert bool(calls[-1].get("question")) == bool(prefix)
    fresh.close()
