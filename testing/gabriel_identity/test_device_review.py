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
    # Replace the exact source cited by the outstanding detection review.
    old = room.reviews.pending["detection_engineering"][0].with_suffix(".advice")
    ids.append(record(room, 3, "Low alert open"))
    assert not old.with_suffix(".specialist").exists()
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


def test_answered_question_survives_only_per_check_support_growth(tmp_path):
    from copy import deepcopy

    room, ids = review_case()
    initial = room.read(room.case, ids)
    worker = device.Reviews(tmp_path)
    worker.submit(initial)
    role = "dfir_evidence"
    path, original, _ = worker.pending[role]
    device.publish(path.with_suffix(".advice"), 0)
    prior = worker.snapshot()["results"][role]
    later = deepcopy(initial)
    row = later["roles"][role]
    extra = str(uuid4())
    for run in [row["skill"], *row["additional_skills"]]:
        if run["executed"] and run["evidence"]:
            run["evidence"].append(extra)
    worker.submit(later)
    assert worker.results[role] == prior and extra not in prior["evidence"]
    assert extra in worker.bindings[role][1]
    changed = deepcopy(later)
    changed["roles"][role]["priority"] = (
        "urgent_review" if row["priority"] != "urgent_review" else "review"
    )
    assert role not in worker.matching(changed)
    changed = deepcopy(later)
    changed["roles"][role]["skill"]["evidence"].remove(original[0])
    assert role not in worker.matching(changed)
    worker.cancel()
    assert not worker.origins and not list(tmp_path.iterdir())


def make_return(monkeypatch, tmp_path):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    first = record(room, 1, "Benign detection trial: expected miss, observed match")
    request = room.reviews.pending["detection_engineering"][0]
    device.publish(request.with_suffix(".advice"), 1)
    room.record(room.case, **navigation(2, "dashboard", links=["monitoring"]))
    target = navigation(2, "monitoring", "Host: NEVER-SHARE-007\nTelemetry missing")
    room.record(room.case, **target)
    (path,) = tmp_path.glob("*.challenge")
    packet = device.read(path)
    assert device.valid_challenge(packet)
    assert packet["sender"] == "detection_engineering"
    assert packet["signals"] == ["coverage state missing"]
    for token in ("NEVER", first, target["evidence"], "desk.invalid", "2026"):
        assert token not in json.dumps(packet)
    return room, path, [first, target["evidence"]]


def test_sender_challenges_return_and_new_view_cites_it(monkeypatch, tmp_path):
    room, path, refs = make_return(monkeypatch, tmp_path)
    device.publish(path.with_suffix(".advice"), 1)
    data = navigation(2, "alerts", links=["exposure", "audit", "delete"])
    links = room.record(room.case, **data)
    assert links[1].endswith("/audit") and not any("delete" in x for x in links)
    approval = navigation(2, "audit", "MFA disabled")
    room.record(room.case, **approval)
    report = room.read(room.case, [s["evidence"] for s in room.samples])
    result = report["device_reviews"]
    (challenge,) = result["challenges"]
    assert challenge["evidence"] == refs
    assert challenge["recipient"] == "identity_access"
    (review,) = [q for q in result["followups"] if q.get("challenge")]
    assert review["returned"] == approval["evidence"] and review["checks"]
    assert not result["challenge_pending"] and not list(tmp_path.glob("*.challenge"))
    assert report["attack_status"] == "unknown"
    room.record(room.case, **navigation(2, "monitoring", "Overview"))
    assert not room.followups and not room.challenges.results
    room.close()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("invalid", [True, -1, 4, "open link", None])
def test_invalid_challenge_and_revocation(monkeypatch, tmp_path, invalid):
    room, path, refs = make_return(monkeypatch, tmp_path)
    packet = device.read(path)
    for fields in (
        dict(question=True),
        dict(signals=["visit site"]),
        dict(page="raw"),
        dict(checks=["new instruction"]),
    ):
        assert not device.valid_challenge(dict(packet, **fields))
    device.publish(path.with_suffix(".advice"), invalid)
    report = room.read(room.case, [s["evidence"] for s in room.samples])
    assert report["device_reviews"]["challenge_unavailable"] == 1
    assert not report["device_reviews"]["challenges"]
    room.close()
    assert not list(tmp_path.iterdir())


def test_new_correlation_retains_challenge_but_lost_support_retracts_it(tmp_path):
    queue = device.Challenges(tmp_path)
    sender = "identity_access"
    q = dict(
        sender=sender,
        recipient="incident_scoping",
        step=device.QUESTIONS[sender][1],
        evidence=[str(uuid4())],
        returned=str(uuid4()),
        checks=["review_incident_evidence_gaps"],
    )
    samples = [
        dict(
            evidence=q["returned"],
            facts=[dict(type="activity", data=dict(category="file"))],
        )
    ]
    queue.submit([q], samples)
    (path,) = tmp_path.glob("*.challenge")
    device.publish(path.with_suffix(".advice"), 2)
    first = queue.snapshot([q])
    assert len(first) == 1
    q["checks"].append("correlate_system_events")
    assert queue.snapshot([q]) == first
    queue.submit([q], samples)
    assert not queue.pending and queue.snapshot([q]) == first
    q["checks"].pop(0)
    assert not queue.snapshot([q])
    queue.submit([], [])
    assert not queue.results and not queue.support


def test_provenance_check_allowed_only_for_evidence_review():
    packet = dict(
        sender="dfir_evidence",
        question=0,
        signals=["artifact custody unknown"],
        checks=["audit_provenance"],
    )
    assert device.valid_challenge(packet)
    assert not device.valid_challenge(dict(packet, sender="identity_access"))


@pytest.mark.parametrize(
    "answer,usable",
    [("3 1", True), ("3 0", False), ("4 1", False), ("1 1 extra", False)],
)
def test_model_must_cite_the_return(monkeypatch, answer, usable):
    from types import SimpleNamespace
    from tooling.scripts import gabriel_device_review as server

    packet = dict(
        sender="threat_intelligence",
        question=1,
        signals=["artifact custody unknown"],
        checks=["audit_provenance"],
    )

    def respond(command, **kw):
        payload = json.loads(kw["input"])
        assert payload["mode"] == "evidence_challenge"
        assert "artifact custody unknown" in payload["observations"][1]["content"]
        assert len(payload["options"]) == 4
        return SimpleNamespace(stdout=answer)

    monkeypatch.setattr(server.subprocess, "run", respond)
    if usable:
        assert server.challenge("local", packet) == 3
    else:
        with pytest.raises(ValueError):
            server.challenge("local", packet)


def test_stop_before_challenge_delivery(monkeypatch, tmp_path):
    room, path, refs = make_return(monkeypatch, tmp_path)
    device.publish(path.with_suffix(".advice"), 2)
    room.close()
    assert (
        not room.challenges.pending
        and not room.challenges.results
        and not room.challenges.support
    )
    assert not list(tmp_path.iterdir())
    with pytest.raises(AccessDenied):
        room.read(room.case, refs)


def test_inflight_keeps_its_deadline_and_only_its_original_support(tmp_path):
    from copy import deepcopy

    room, ids = review_case()
    report = room.read(room.case, ids)
    worker = device.Reviews(tmp_path)
    worker.submit(report)
    role = "dfir_evidence"
    original = worker.pending[role]
    other = deepcopy(report)
    extra = str(uuid4())
    row = other["roles"][role]
    for run in [row["skill"], *row["additional_skills"]]:
        if run["executed"] and run["evidence"]:
            run["evidence"].append(extra)
    worker.submit(other)
    assert extra in worker.bindings[role][1]
    assert worker.pending[role] == original
    device.publish(original[0].with_suffix(".advice"), 0)
    assert worker.matching(other)[role]["evidence"] == original[1]
    assert worker.matching(report)[role]["evidence"] == original[1]
    worker.cancel()
    assert not worker.in_flight and not list(tmp_path.iterdir())


def test_delayed_review_steers_an_existing_route_without_recapture(
    monkeypatch, tmp_path
):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    evidence = record(room, 1, "Benign detection trial: expected miss, observed match")
    job = room.reviews.pending["detection_engineering"]
    dashboard = navigation(2, "dashboard", links=["audit", "monitoring", "delete"])
    room.record(room.case, **dashboard)
    room.record(room.case, **navigation(3, "dashboard", links=["exposure"]))
    assert room.reviews.pending["detection_engineering"] == job
    assert not room.pending_routes(2)
    device.publish(job[0].with_suffix(".advice"), 1)
    assert not room.pending_routes(3)
    assert not room.pending_routes(99)
    (url,) = room.pending_routes(2)
    assert url.endswith("/monitoring")
    with pytest.raises(AccessDenied):
        room.authorize(3, url)
    assert not room.followups
    room.authorize(2, url)
    target = navigation(2, "monitoring", "Telemetry missing")
    room.record(room.case, **target)
    (q,) = room.followups.values()
    assert q["evidence"] == [evidence]
    assert q["returned"] == target["evidence"] and q["checks"]
    assert not room.pending_routes(2)
    room.close()
    with pytest.raises(AccessDenied):
        room.pending_routes(2)
    assert not room.tick_questions and not list(tmp_path.iterdir())


def test_superseded_delayed_priority_cannot_claim_a_return(monkeypatch, tmp_path):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    record(room, 1, "Benign detection trial: expected miss, observed match")
    room.record(room.case, **navigation(2, "dashboard", links=["monitoring"]))
    job = room.reviews.pending["detection_engineering"]
    device.publish(job[0].with_suffix(".advice"), 1)
    (url,) = room.pending_routes(2)
    record(room, 1, "Overview")
    room.authorize(2, url)
    room.record(room.case, **navigation(2, "monitoring", "Telemetry missing"))
    assert not room.followups
    room.close()


def test_changed_packet_supersedes_work_even_with_same_evidence(tmp_path):
    from copy import deepcopy

    room, ids = review_case()
    report = room.read(room.case, ids)
    worker = device.Reviews(tmp_path)
    worker.submit(report)
    role = "dfir_evidence"
    old_path, original, _ = worker.pending[role]
    changed = deepcopy(report)
    row = changed["roles"][role]
    row["priority"] = (
        "review" if row["priority"] == "urgent_review" else "urgent_review"
    )
    worker.submit(changed)
    new_path, refs, _ = worker.pending[role]
    assert refs == original and new_path != old_path and not old_path.exists()
    old_reply = old_path.with_suffix(".advice")
    device.publish(old_reply, 0)
    assert role not in worker.matching(changed)
    old_reply.unlink()
    device.publish(new_path.with_suffix(".advice"), 2)
    assert worker.matching(changed)[role]["step"] == device.options(role)[2]
    worker.cancel()
    assert not list(tmp_path.iterdir())


def test_unavailable_review_diagnostics_are_fixed_and_do_not_accept_late_results(monkeypatch, tmp_path):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room, ids = review_case()
    queue = room.reviews
    (role, (path, _, deadline)), (other, (bad, _, _)) = list(queue.pending.items())[:2]
    device.publish(bad.with_suffix(".advice"), "private untrusted text")
    results = queue.snapshot()["results"]
    assert results[other] == dict(state="unavailable", reason="invalid_reply")
    device.publish(path.with_suffix(".advice"), 0)
    monkeypatch.setattr(device, "monotonic", lambda: deadline + 1)
    results = queue.snapshot()["results"]
    assert results[role] == dict(state="unavailable", reason="deadline")
    assert "private" not in str(results)
    room.close()


def test_generation_preflight_fails_closed_without_printing_model_output(monkeypatch):
    import subprocess
    from testing.gabriel_browser.channel_trial_mac import check_generation
    from tooling.scripts import gabriel_device_review as reviewer

    def failure(model, prompt):
        raise subprocess.CalledProcessError(3, [model], stderr="sensitive")

    monkeypatch.setattr(reviewer, "decide", failure)
    with pytest.raises(SystemExit, match="on-device generation failed") as exc:
        check_generation("local")
    assert "sensitive" not in str(exc.value)
    monkeypatch.setattr(reviewer, "decide", lambda model, prompt: 0)
    assert check_generation("local") is None


@pytest.mark.parametrize("proposal", ["telemetry_health", "identity_access", None])
def test_live_question_informs_supervisor_and_tracks_return(monkeypatch, tmp_path, proposal):
    from gabriel.identity import hermes_dispatch

    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    anchor = record(room, 1, "Benign detection trial: expected miss, observed match")
    job = room.reviews.pending["detection_engineering"][0]
    device.publish(job.with_suffix(".advice"), 1)
    view = navigation(2, "overview", links=["audit", "monitoring"])
    step = device.QUESTIONS["detection_engineering"][1]

    def choose(root, packet, cancelled):
        assert hermes_dispatch.validated(packet)["question"] == step
        assert anchor not in str(packet) and "expected miss" not in str(packet)
        for bad in (dict(question="go to another tab"), dict(question=[]),
                    dict(pending=["identity_access"]), dict(conflict=True),
                    dict(evidence_only=True)):
            with pytest.raises(ValueError):
                hermes_dispatch.validated(dict(packet, **bad))
        return proposal

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    plan = room.plan(room.case, [], pending=["identity_access"], **view)
    assert plan["lead"] == proposal
    assert plan["specialist_question"] == dict(sender="detection_engineering", step=step, recipient="telemetry_health")
    view["orientation"]["supervision"] = plan
    assert room.record(room.case, **view)[1].endswith("/monitoring")
    assert room.pending_routes(2)[0].endswith("/monitoring")
    from gabriel.identity import browser_review, investigation_report
    for surface in [browser_review.render("/case", room.report, 2),
                    investigation_report.build(room.run_id, room.samples, room.report, 2)]:
        assert step in surface
        assert ("Gabriel also suggested" in surface) == (proposal == "identity_access")
    answer = navigation(2, "monitoring", "Telemetry missing")
    room.record(room.case, **answer)
    (question,) = room.followups.values()
    assert question["evidence"] == [anchor] and question["returned"] == answer["evidence"]
    assert question["step"] == step and question["checks"]
    room.close()


def test_live_question_priority_and_interruption():
    assert len(device.QUESTION_OWNERS) == 52
    assert set(device.QUESTION_OWNERS.values()) == device.ROLES
    report = dict(sources=[dict(evidence="early"), dict(evidence="late")], priorities=[],
                  roles={"alert_triage": dict(priority="review"),
                         "telemetry_health": dict(priority="visibility_gap")})
    earlier, gap = device.referrals({
        "alert_triage": dict(step=device.QUESTIONS["alert_triage"][1], evidence=["early"]),
        "telemetry_health": dict(step=device.QUESTIONS["telemetry_health"][0], evidence=["late"]),
    })
    assert device.next_question([earlier, gap], report) == gap
    assert device.next_question([earlier, dict(gap, evidence=["missing"])], report) == earlier
    assert device.next_question([earlier, dict(gap, inquiry=True)], report) is None
    report["priorities"].append(dict(state="prompt_review"))
    assert device.next_question([earlier, gap], report) is None


@pytest.mark.parametrize("sender,index", [
    (role, i) for role, steps in device.QUESTIONS.items() for i in range(len(steps))
])
def test_referral_precedence_requires_current_question(sender, index):
    from gabriel.identity.local_investigation import order_views
    from gabriel.identity import hermes_dispatch
    from gabriel.identity.role_lessons import referral_prompt

    step = device.QUESTIONS[sender][index]
    recipient = device.REVIEWERS[sender][index]
    roles = sorted(device.ROLES)
    alternate = roles[(roles.index(recipient) + 1) % len(roles)]
    packet = dict(question=step, options=roles, pending=roles, gaps=[], prior=[],
                  last=[], conflict=False)
    assert hermes_dispatch.validated(packet)["question"] == step
    assert step in referral_prompt(roles, step)
    links = {"https://desk.invalid/docs/view-" + uuid4().hex[:8]: role for role in roles}
    referral = dict(sender=sender, step=step, recipient=recipient)
    orientation = dict(source_url="https://desk.invalid/overview", candidate_roles=links,
                       read_only_candidates=list(links),
                       supervision=dict(lead=alternate, pending=roles, specialist_question=referral))
    report = dict(roles={}, sources=[])
    ordered = order_views(orientation, report, questions=[dict(referral, evidence=["current"])])
    assert set(ordered[1:]) == set(links)
    assert [links[url] for url in ordered[1:3]] == [recipient, alternate]
    assert links[order_views(orientation, report)[1]] == alternate


@pytest.mark.parametrize("response,state", [
    ("other", "unlinked"),
    ("mixed", "ambiguous"),
    ("decoy", "unlinked"),
    ("empty", "unlinked"),
])
def test_scoped_referral_seeks_another_view_after_wrong_subject(monkeypatch, tmp_path, response, state):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    host, other = "asset-" + uuid4().hex[:8], "asset-" + uuid4().hex[:8]
    header = "\t\tHost\tAlert ID\tSeverity\tState\n"
    anchor = record(room, 1, header + f"\t{host}\talert-321\thigh\topen")
    job = room.reviews.pending["alert_triage"][0]
    device.publish(job.with_suffix(".advice"), 0)
    desk = navigation(2, "overview", links=["backups", "assets", "exposure"])
    first = room.record(room.case, **desk)[1]
    assert first.endswith("/assets")
    room.authorize(2, first)
    exposure = "\t\tHost\tSeverity\tReachable\tMitigated\n"
    valid = f"\t{host}\tHigh\tYes\tNo"
    text = exposure + f"\t{other}\tCritical\tYes\tNo"
    if response == "mixed":
        text += "\n" + valid
    elif response == "decoy":
        text += f"\n\t\tHost\tLog source\tCoverage\n\t{host}\tEdge\tMissing"
    elif response == "empty":
        text = "Overview"
    wrong = navigation(2, "assets", text)
    room.record(room.case, **wrong)
    q = next(iter(room.followups.values()))
    assert q["return_review"] == dict(state=state, evidence=[anchor, wrong["evidence"]])
    assert not q["checks"] and not room.challenges.pending
    if response != "empty":
        assert wrong["evidence"] in room.report["roles"]["exposure_vulnerability"]["evidence"]
    second = room.pending_routes(2)[0]
    assert second.endswith("/exposure")
    room.authorize(2, second)
    right = navigation(2, "exposure", exposure + valid)
    room.record(room.case, **right)
    answered = next(q for q in room.followups.values() if q.get("returned") == right["evidence"])
    assert answered["return_review"] == dict(state="additional", evidence=[anchor, right["evidence"]])
    assert answered["checks"] and len(room.challenges.pending) == 1
    assert not room.pending_routes(2)
    assert host not in str(answered)
    record(room, 1, "Overview")
    assert not room.followups and not room.challenges.pending
    room.close()


def test_challenge_keeps_original_subject_and_rejects_mixed_coverage(tmp_path, monkeypatch):
    from gabriel.identity.hermes_dispatch import feedback

    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    alert = "\t\tHost\tAlert ID\tSeverity\tState\n\tunit-261\talert-929\thigh\topen"
    ref = record(room, 1, alert)
    device.publish(room.reviews.pending["alert_triage"][0].with_suffix(".advice"), 0)
    room.record(room.case, **navigation(2, "overview", links=["assets", "monitoring", "health"]))
    exposure = navigation(2, "assets", "\t\tHost\tSeverity\tReachable\tMitigated\n\tunit-261\tHigh\tYes\tNo")
    room.record(room.case, **exposure)
    (job,) = tmp_path.glob("*.challenge")
    device.publish(job.with_suffix(".advice"), 0)
    assert room.pending_routes(2)[0].endswith("/health")
    room.authorize(2, "https://desk.invalid/health")
    header = "\t\tHost\tLog source\tCoverage\n"
    matching = "\tunit-261\tEndpoint\tAvailable"
    mixed = navigation(2, "health", header + matching + "\n\tunit-909\tEndpoint\tMissing")
    room.record(room.case, **mixed)
    assert not room.handoffs.pending
    assert "telemetry_health ambiguous" in feedback(room.followups.values())
    assert room.pending_routes(2)[0].endswith("/monitoring")
    room.authorize(2, "https://desk.invalid/monitoring")
    final = navigation(2, "monitoring", header + matching)
    room.record(room.case, **final)
    rows = [q for q in room.followups.values() if q.get("challenge")]
    assert [q["return_review"]["state"] for q in rows] == ["ambiguous", "additional"]
    assert not rows[0]["checks"] and rows[1]["checks"]
    assert rows[1]["return_review"]["evidence"] == [ref, exposure["evidence"], final["evidence"]]
    assert "unit-261" not in str(rows)
    room.close()


@pytest.mark.parametrize("other,expected", [("alert-929", "additional"), ("alert-923", "unlinked")])
def test_original_alert_history_needs_same_identifier(monkeypatch, tmp_path, other, expected):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    header = "\t\tHost\tAlert ID\tSeverity\tState\n\tunit-261\t"
    record(room, 1, header + "alert-929\thigh\topen")
    device.publish(room.reviews.pending["alert_triage"][0].with_suffix(".advice"), 3)
    desk = navigation(2, "overview", links=["alerts"])
    room.record(room.case, **desk)
    room.authorize(2, "https://desk.invalid/alerts")
    room.record(room.case, **navigation(2, "alerts", header + other + "\thigh\tresolved"))
    q = next(iter(room.followups.values()))
    assert q["return_review"]["state"] == expected
    assert bool(q["checks"]) == (expected == "additional")
    room.close()
