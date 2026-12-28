"""Network-free Workbench exercise. Native model used only by explicit opt-in."""
import json
import os
from time import sleep, monotonic
from uuid import uuid4
import pytest
from gabriel.identity import device_review as device
from gabriel.identity.local_investigation import LocalRoom
from gabriel.identity.service import AccessDenied
from test_local_investigation import record


def review_case():
    room = LocalRoom(uuid4())
    texts = [
        "Telemetry missing\nHigh alert open\nFailed login: 18\nMFA disabled",
        "Policy drift detected\nHigh exposure: reachable\nResponse dependency check failed",
        "Restore check failed\nIndicator match valid until 2028-04-18T00:00:00Z",
        "Memory dump SHA256: "
        + "d" * 64
        + "\nBenign detection trial: expected miss, observed match",
        "High alert resolved\nEventCode\ncount\n4625\n18",
    ]
    ids = [record(room, i, "Host: SAMPLE-89\n" + text) for i, text in enumerate(texts)]
    return room, ids


def test_revision_and_stop(monkeypatch, tmp_path):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room, ids = review_case()
    files = list(tmp_path.glob("*.specialist"))
    assert len(files) == 13
    for path in files:
        packet = device.read(path)
        assert device.valid(packet)
        assert not device.valid(dict(packet, raw="injected"))
        assert not device.valid(dict(packet, checks=["open website"]))
        assert "SAMPLE" not in json.dumps(packet)
        assert not any(ref in path.read_text() for ref in ids)
    old = files[0].with_suffix(".advice")
    ids.append(record(room, 7, "Low alert open"))
    device.publish(old, 0)
    assert not room.read(room.case, ids)["device_reviews"]["results"]
    old.unlink()
    for path in tmp_path.glob("*.specialist"):
        device.publish(path.with_suffix(".advice"), True)
    report = room.read(room.case, ids)
    assert not report["model_used"]
    assert all(
        r["state"] == "unavailable"
        for r in report["device_reviews"]["results"].values()
    )
    record(room, 8, "High alert open")
    assert list(tmp_path.iterdir())
    room.close()
    assert not list(tmp_path.iterdir())
    with pytest.raises(AccessDenied):
        room.read(room.case, ids)


def test_advice_cannot_change_findings(monkeypatch, tmp_path):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room, ids = review_case()
    for path in tmp_path.glob("*.specialist"):
        device.publish(path.with_suffix(".advice"), 2)
    assert_results(room, ids)


def assert_results(room, ids):
    report = room.read(room.case, ids)
    results = report["device_reviews"]["results"]
    assert set(results) == set(report["roles"]) == device.ROLES
    assert report["model_used"] and report["roles"] == room.report["roles"]
    for role, row in results.items():
        assert row["state"] == "ready", role
        assert row["step"] in device.options(role)
        assert set(row["evidence"]) <= set(ids) and row["evidence"]
    room.close()


if __name__ == "__main__":
    assert os.environ["GABRIEL_DEVICE_QUEUE"]
    room, ids = review_case()
    try:
        deadline = monotonic() + 125
        while monotonic() < deadline:
            snapshot = room.read(room.case, ids)["device_reviews"]
            if not snapshot["pending"]:
                break
            sleep(0.25)
        print(
            json.dumps(
                {r: v.get("step", v["state"]) for r, v in snapshot["results"].items()}
            ),
            flush=True,
        )
        assert_results(room, ids)
    finally:
        room.close()


@pytest.mark.parametrize(
    "authorization,state",
    [("Yes", "reported_approved"), ("Unknown", "check_scope"), ("No", "prompt_review")],
)
def test_unseen_modules_and_cited_report(authorization, state):
    """Traverse observed module links and check the report against withheld outcomes."""
    from gabriel.identity.browser_review import render

    room = LocalRoom(uuid4())
    receipts = {}
    # A fresh set of device names and paths. No prompt or objective goes to the room.
    account = "unit-" + uuid4().hex[:8]
    pages = {
        "dashboard": ("Overview", ["audit", "monitoring", "delete"]),
        "monitoring": ("Telemetry missing", ["cloud"]),
        "audit": (
            "\t\tHost\tIdentity Event\tAuthorized\n\t"
            + account
            + "\tPrivilege grant\t"
            + authorization,
            ["monitoring"],
        ),
        "cloud": (
            "\t\tHost\tCloud Finding\tState\tAuthorized\n\t"
            + account
            + "\tPublic access\tPresent\t"
            + authorization,
            ["dashboard"],
        ),
    }
    origin = "https://unfamiliar.invalid/"
    todo = [origin + "dashboard"]
    while todo:
        url = todo.pop(0)
        if url in receipts:
            continue
        if receipts:
            room.authorize(1, url)
        text, links = pages[url.removeprefix(origin)]
        receipts[url] = str(uuid4())
        options = room.record(
            room.case,
            lease="1",
            evidence=receipts[url],
            digest="b" * 64,
            when="2026-06-01T11:03:00Z",
            content=text,
            orientation=dict(
                source_url=url,
                reported_page_candidates=links,
                read_only_candidates=[origin + x for x in links],
                read_only_candidate_count=len(links),
            ),
            survey=dict(title="Index", headings=[]),
        )
        assert origin + "delete" not in options
        todo.extend(options)
    assert len(receipts) == 4
    report = room.read(room.case, list(receipts.values()))
    assert report["attack_status"] == "unknown"
    entries = {entry["owner"]: entry for entry in report["priorities"]}
    assert entries["telemetry_health"]["state"] == "gap"
    for role, page in [("identity_access", "audit"), ("cloud_supply_chain", "cloud")]:
        assert entries[role]["state"] == state
        assert entries[role]["evidence"] == [receipts[origin + page]]
    html = render("/cases/" + room.case, report, len(receipts))
    assert "Review priorities" in html and account not in html
    assert all("/evidence/" + ref in html for ref in receipts.values())
    room.close()


def navigation(lease, page, content="Overview", links=()):
    root = "https://desk.invalid/"
    return dict(
        lease=str(lease),
        evidence=str(uuid4()),
        digest="d" * 64,
        when="2026-01-02T00:00:00Z",
        content=content,
        orientation=dict(
            source_url=root + page,
            reported_page_candidates=[],
            read_only_candidates=[root + x for x in links],
            read_only_candidate_count=len(links),
        ),
        survey=dict(title="Desk", headings=[]),
    )


def test_questions_have_only_known_recipients():
    assert set(device.REVIEWERS) == set(device.QUESTIONS) == device.ROLES
    for role, targets in device.REVIEWERS.items():
        assert len(targets) == len(device.QUESTIONS[role]) == 4
        assert set(targets) <= device.ROLES


@pytest.mark.parametrize(
    "content,expected", [("Telemetry missing", True), ("Overview", False)]
)
def test_cross_tab_model_question_requires_actual_cited_check(
    monkeypatch, tmp_path, content, expected
):
    from gabriel.identity import hermes_dispatch

    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    source = record(room, 1, "Benign detection trial: expected miss, observed match")
    request = next(
        p
        for p in tmp_path.glob("*.specialist")
        if device.read(p)["role"] == "detection_engineering"
    )
    device.publish(request.with_suffix(".advice"), 1)
    start = navigation(2, "dashboard", links=["audit", "monitoring", "delete"])

    def choose(root, packet, cancelled):
        assert hermes_dispatch.validated(packet)["pending"] == ["telemetry_health"]
        assert source not in json.dumps(packet) and "desk.invalid" not in json.dumps(
            packet
        )
        return None

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    plan = room.plan(room.case, [], **start)
    assert plan["pending"] == ["telemetry_health"]
    # The fallback must work with no supervisor decision and no UI poll.
    links = room.record(room.case, **start)
    assert links[1] == "https://desk.invalid/monitoring" and not any(
        "delete" in x for x in links
    )
    refs = [source, start["evidence"]]

    def follow():
        return room.read(room.case, refs)["device_reviews"]["followups"]

    assert len(follow()) == 1 and "returned" not in follow()[0]
    assert follow()[0]["evidence"] == [source]
    unrelated = navigation(3, "monitoring")
    room.record(room.case, **unrelated)
    refs.append(unrelated["evidence"])
    assert "returned" not in follow()[0]
    room.authorize(2, links[1])
    target = navigation(2, "monitoring", content)
    room.record(room.case, **target)
    refs.append(target["evidence"])
    (answer,) = follow()
    assert answer["returned"] == target["evidence"]
    assert bool(answer["checks"]) == expected
    assert answer["recipient"] == "telemetry_health"
    assert room.read(room.case, refs)["attack_status"] == "unknown"
    record(room, 1, "Overview")
    refs[:] = [s["evidence"] for s in room.samples]
    assert not follow()
    room.close()
    assert not room.followups and not list(tmp_path.iterdir())


def test_unanswered_question_can_follow_another_view_then_yield(monkeypatch, tmp_path):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    record(room, 1, "Benign detection trial: expected miss, observed match")
    request = next(
        p
        for p in tmp_path.glob("*.specialist")
        if device.read(p)["role"] == "detection_engineering"
    )
    device.publish(request.with_suffix(".advice"), 1)

    def visit(page, text, links):
        if page != "dashboard":
            room.authorize(2, "https://desk.invalid/" + page)
        data = navigation(2, page, text, links)
        return room.record(room.case, **data)[1], data["evidence"]

    first, _ = visit("dashboard", "Overview", ["audit", "monitoring"])
    assert first.endswith("/monitoring")
    second, empty = visit("monitoring", "No data presented", ["audit", "health"])
    assert second.endswith("/health")
    immediate, proof = visit(
        "health", "Telemetry missing", ["audit", "alerts", "status"]
    )
    assert not immediate.endswith("/status")
    next_page, _ = visit("alerts", "Overview", ["audit", "status"])
    assert next_page.endswith("/audit")
    rows = room.read(room.case, [r["evidence"] for r in room.samples])[
        "device_reviews"
    ]["followups"]
    assert [q["returned"] for q in rows] == [empty, proof]
    assert rows[0]["checks"] == [] and rows[1]["checks"]
    room.close()


def test_replaced_source_invalidates_ready_advice_before_navigation(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    record(room, 1, "Benign detection trial: expected miss, observed match")
    request = next(
        p
        for p in tmp_path.glob("*.specialist")
        if device.read(p)["role"] == "detection_engineering"
    )
    device.publish(request.with_suffix(".advice"), 1)
    record(room, 1, "Overview")
    room.record(room.case, **navigation(2, "dashboard", links=["monitoring"]))
    assert not room.followups
    room.close()


@pytest.mark.parametrize("replace_during_call", [True, False])
def test_superseded_cross_tab_referral_does_not_steer_order(
    monkeypatch, tmp_path, replace_during_call
):
    from gabriel.identity import hermes_dispatch

    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    # Cover monitoring first, otherwise the custody worker independently requests it.
    record(room, 3, "Telemetry missing")
    record(room, 1, "Benign detection trial: expected miss, observed match")
    request = next(
        p
        for p in tmp_path.glob("*.specialist")
        if device.read(p)["role"] == "detection_engineering"
    )
    device.publish(request.with_suffix(".advice"), 1)
    start = navigation(2, "dashboard", links=["audit", "monitoring"])

    def choose(root, packet, cancelled):
        assert packet["pending"] == ["telemetry_health"]
        if replace_during_call:
            record(room, 1, "Overview")
        return "telemetry_health"

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    plan = room.plan(room.case, [], **start)
    if not replace_during_call:
        assert plan["lead"] == "telemetry_health"
        record(room, 1, "Overview")
    else:
        assert not plan["lead"] and not plan.get("pending")
    start["orientation"]["supervision"] = plan
    routes = room.record(room.case, **start)
    assert routes[1].endswith("/audit")
    assert room.record(room.case, **start) == routes
    assert not room.followups and not room.planned_questions
    room.close()
