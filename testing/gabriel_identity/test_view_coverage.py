"""Coverage is case-local and cannot authorize navigation."""
from types import SimpleNamespace
from uuid import uuid4

import pytest
from gabriel.identity import browser_review, hermes_dispatch
from gabriel.identity.investigation_report import build
from gabriel.identity.local_investigation import LocalRoom
from gabriel.identity.service import AccessDenied
from test_device_review import navigation


def test_same_path_distinct_leases_and_no_untrusted_candidates():
    room = LocalRoom(uuid4())
    for tab in (1, 2):
        item = navigation(
            tab, "overview", links=["alerts", "alerts", "reference", "delete"]
        )
        item["orientation"]["read_only_candidates"].append(
            "https://another.invalid/logs"
        )
        room.record(room.case, **item)
    room.record(room.case, **navigation(1, "alerts"))
    room.record(room.case, **navigation(1, "alerts"))
    assert room.report["view_coverage"] == dict(
        candidates=4, uncaptured=3, unassigned=2, roles={"alert_triage": 1}
    )
    text = build(room.run_id, room.samples, room.report, 4)
    assert "3 without a recorded capture" in text and "alert triage (1)" in text
    assert "desk.invalid" not in text
    room.close()
    assert not room.coverage.discovered and not room.coverage.visited


def test_plan_on_leaf_only_uses_unvisited_siblings_on_matching_lease(monkeypatch):
    room = LocalRoom(uuid4())
    room.record(
        room.case,
        **navigation(1, "overview", links=["alerts", "audit", "logs", "delete"])
    )
    room.record(room.case, **navigation(2, "overview", links=["exposure"]))
    room.record(room.case, **navigation(1, "logs"))
    packets = []

    def choose(root, packet, cancelled):
        packets.append(hermes_dispatch.validated(packet))
        return packet["options"][0]

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    item = navigation(1, "alerts")
    item["orientation"]["supervision"] = room.plan(room.case, [], **item)
    assert packets[0]["options"] == ["identity_access"]
    room.record(room.case, **item)
    assert room.pending_routes(1) == ["https://desk.invalid/audit"]
    assert not room.pending_routes(2)
    with pytest.raises(AccessDenied):
        room.authorize(1, "https://desk.invalid/exposure")
    room.record(room.case, **navigation(1, "audit"))
    assert not room.pending_routes(1)


def test_coverage_survives_eviction_and_missed_domain_is_an_opt_in_gap(monkeypatch):
    room = LocalRoom(uuid4())
    room.record(room.case, **navigation(1, "overview", links=["audit", "alerts"]))
    room.record(room.case, **navigation(1, "alerts"))
    for i in range(2, 8):
        for page in ["reports", "history", "assets", "metrics", "logs"]:
            room.record(room.case, **navigation(i, page, "MFA disabled"))
    assert len(room.samples) == 24
    assert room.report["view_coverage"]["roles"] == {"identity_access": 1}
    conn = SimpleNamespace(
        execute=lambda *args: SimpleNamespace(
            fetchall=lambda: [dict(item, source_label="old") for item in original]
        )
    )
    monkeypatch.setattr(browser_review, "read_view", lambda *args: args[-1])
    original = []
    prior = LocalRoom(uuid4())
    for tab, view in [
        (1, navigation(1, "overview", links=["audit"])),
        (2, navigation(2, "logs", "MFA disabled")),
    ]:
        prior.record(prior.case, **view)
    original.extend(prior.samples)
    args = (None, conn, SimpleNamespace(organization_id=uuid4()), prior.case, "new")
    assert "identity_access" not in browser_review.previous_gaps(*args)
    unvisited = []
    assert "identity_access" not in browser_review.previous_gaps(
        *args, pending=[], unvisited=unvisited
    )
    assert unvisited == ["identity_access"]


def test_unassigned_page_cannot_recycle_a_prior_specialty(monkeypatch):
    room = LocalRoom(uuid4())
    room.record(room.case, **navigation(2, "alerts", "High alert open"))
    calls = []

    def choose(root, packet, cancelled):
        calls.append(hermes_dispatch.validated(packet))
        return packet["options"][0]

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    plan = room.plan(room.case, [], **navigation(1, "reference", "Index of terms"))
    assert not calls and plan["focus"] == "none" and plan["lead"] is None
    plan = room.plan(room.case, [], **navigation(1, "details", "MFA disabled"))
    assert calls[0]["evidence_only"] is True and plan["focus"] == "evidence"
    assert "identity_access" in calls[0]["options"]
    assert "dfir_evidence" not in calls[0]["options"]
    with pytest.raises(ValueError):
        hermes_dispatch.validated(dict(calls[0], evidence_only="arbitrary content"))


def test_resume_across_unrelated_runs_requires_new_routes_and_current_evidence(monkeypatch):
    case = uuid4()
    rows = []

    def save(label, content, links=()):
        room = LocalRoom(case)
        room.record(case, **navigation(label, "overview", content, links))
        rows.insert(0, dict(room.samples[0], source_label=label))

    save("first", "Telemetry missing", ["audit"])
    save("second", "High alert open")
    conn = SimpleNamespace(execute=lambda *args: SimpleNamespace(fetchall=lambda: rows))
    monkeypatch.setattr(browser_review, "read_view", lambda *args: args[-1])

    def resume():
        pending, missed = [], []
        gaps = browser_review.previous_gaps(
            None, conn, SimpleNamespace(organization_id=uuid4()), case, "next",
            pending=pending, unvisited=missed,
        )
        return gaps, pending, missed

    gaps, pending, missed = resume()
    assert "telemetry_health" in gaps
    assert pending == ["telemetry_health"] and missed == ["identity_access"]
    packets = []

    def choose(root, packet, cancelled):
        packets.append(hermes_dispatch.validated(packet))
        return packet["pending"][0]

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    fresh = LocalRoom(case)
    new = navigation(9, "overview", links=["backups", "monitoring"])
    plan = fresh.plan(case, gaps, pending=pending + missed, **new)
    assert packets[0]["pending"] == ["telemetry_health"]
    new["orientation"]["supervision"] = plan
    assert fresh.record(case, **new)[1].endswith("/monitoring")
    assert fresh.report["incident_brief"] is None and not fresh.report["priorities"]
    with pytest.raises(AccessDenied):
        fresh.authorize(9, "https://desk.invalid/audit")

    save("third", "MFA disabled")
    assert resume()[2] == []
    # The oldest run straddles the read budget. Never use its partial contents.
    rows.extend([rows[-1]] * (257 - len(rows)))
    assert "telemetry_health" not in resume()[1]


@pytest.mark.parametrize("code,owner,page", [
    ("issuerPolicy", "identity_access", "audit"),
    ("resourceScope", "incident_scoping", "timeline"),
    ("sourceClocks", "dfir_evidence", "evidence"),
    ("laterAttempts", "threat_hunting", "logs"),
    ("activityRecord", "dfir_evidence", "evidence"),
    ("activitySchema", "telemetry_health", "monitoring"),
    ("activityLog", "threat_hunting", "logs"),
    ("receiptObject", "dfir_evidence", "evidence"),
    ("networkOperation", "incident_scoping", "timeline"),
    ("authorizationRequest", "identity_access", "audit"),
])
def test_specific_comparison_requires_fresh_route_and_pending_owner(monkeypatch, code, owner, page):
    calls = []

    def choose(root, packet, cancelled):
        calls.append(hermes_dispatch.validated(packet))
        return packet["options"][0]

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    fresh = LocalRoom(uuid4())
    args = navigation(8, "overview", links=[page, "backups"])
    plan = fresh.plan(fresh.case, [], pending=[owner], comparisons=[code], **args)
    assert calls[0]["resume_check"] == plan["resume_check"] == code
    for changes in [
        dict(resume_check="untrusted"),
        dict(resume_check=[]),
        dict(conflict=True),
        dict(pending=[]),
        dict(evidence_only=True),
    ]:
        with pytest.raises(ValueError):
            hermes_dispatch.validated(dict(calls[0], **changes))

    for links, pending in [(["backups"], [owner]), ([page], [])]:
        args = navigation(9, "overview", links=links)
        plan = fresh.plan(fresh.case, [], pending=pending, comparisons=[code], **args)
        assert "resume_check" not in calls[-1] and "resume_check" not in plan
    fresh.close()


def test_expanded_view_budget_is_per_lease_and_cannot_be_added_after_capture():
    room = LocalRoom(uuid4())
    room.approve_extended_lease(2)
    for lease in (1, 2):
        room.record(room.case, **navigation(lease, "overview", links=[
            "docs/view-" + str(i) for i in range(19)
        ]))
        assert len(room.routes[str(lease)]) == 20
        with pytest.raises(AccessDenied):
            room.approve_extended_lease(lease)
        room.record(room.case, **navigation(lease, "docs/view-0", links=[
            "docs/view-" + str(i) for i in range(19, 38)
        ]))
        assert len(room.routes[str(lease)]) == (32 if lease == 2 else 20)
        with pytest.raises(AccessDenied):
            room.authorize(lease, "https://desk.invalid/docs/view-31")
    extra = "https://desk.invalid/docs/view-19"
    with pytest.raises(AccessDenied):
        room.authorize(1, extra)
    room.authorize(2, extra)
    room.close()
    with pytest.raises(AccessDenied):
        room.authorize(2, extra)


@pytest.mark.parametrize("question,code,owner,route", [
    ("effective policy", "issuerPolicy", "identity_access", "audit"),
    ("resource scope", "resourceScope", "incident_scoping", "timeline"),
    ("source clocks", "sourceClocks", "dfir_evidence", "evidence"),
    ("later attempts", "laterAttempts", "threat_hunting", "logs"),
])
def test_reopen_identity_question_without_old_facts(monkeypatch, question, code, owner, route):
    from test_token_review import entry

    case = uuid4()
    room = LocalRoom(case)
    room.queue = "isolated"
    secret = uuid4().hex

    def reviewer(root, packet, cancelled):
        if "identity_observation" in packet:
            return dict(packet["identity_observation"], recommendation="retry", question=question)
        return None

    monkeypatch.setattr(hermes_dispatch, "request", reviewer)
    old = navigation(1, "audit", entry(secret, 3, "active", "denied"))
    old["orientation"]["supervision"] = room.plan(case, [], **old)
    room.record(case, **old)
    checks = browser_review.pending_checks(room.report)
    assert checks == [code]
    assert browser_review.pending_checks(room.report, {owner}) == []
    pending = browser_review.pending_roles(room.report)
    assert owner in pending
    room.close()

    fresh = LocalRoom(case)
    args = navigation(2, "overview", links=["backups", route])
    pending.insert(0, "recovery_learning")
    plan = fresh.plan(case, [], pending=pending, comparisons=checks, **args)
    assert plan["resume_check"] == code and plan["lead"] is None
    args["orientation"]["supervision"] = plan
    assert fresh.record(case, **args)[1].endswith("/" + route)
    assert not fresh.report["token_reviews"] and fresh.report["incident_brief"] is None
    for text in (browser_review.render("/case", fresh.report, 1),
                 build(fresh.run_id, fresh.samples, fresh.report, 1)):
        assert plan["resume_question"] in text
        assert secret not in text and old["evidence"] not in text
    fresh.close()


def test_rediscovery_is_bound_to_live_links_and_completed_checks():
    from gabriel.identity.route_learning import observed_pages, apply_page_hints
    room = LocalRoom(uuid4())
    text = "\t\tAlert ID\tSeverity\tState\n\talert-91\tHigh\tOpen"
    room.record(room.case, **navigation(1, "docs/view-42", text))
    pages = observed_pages(room.samples, room.report)
    assert list(pages.values()) == ["alert_triage"]
    url = "https://desk.invalid/docs/view-42"
    view = navigation(2, "overview", links=["docs/view-44", "docs/view-42"])
    orientation = view["orientation"]
    before = orientation["read_only_candidates"][:]
    apply_page_hints(orientation, pages)
    assert orientation["read_only_candidates"] == before
    assert orientation["candidate_roles"] == {url: "alert_triage"}
    assert orientation["rediscovered_roles"] == ["alert_triage"]
    fresh = LocalRoom(room.case)
    assert fresh.record(fresh.case, **view)[1] == url
    assert not fresh.report["roles"]["alert_triage"]["skill"]["executed"]
    report = build(fresh.run_id, fresh.samples, fresh.report, 1)
    assert "Prior case navigation hint" in report and "alert-91" not in report
    assert room.samples[0]["evidence"] not in report
    room.report["roles"]["alert_triage"]["skill"]["executed"] = False
    assert list(observed_pages(room.samples, room.report).values()) == [None]


@pytest.mark.parametrize("change", ["absent", "origin", "different", "unsafe", "present"])
def test_old_page_never_adds_or_overrides_a_route(change):
    from hashlib import sha256
    from gabriel.identity.route_learning import apply_page_hints

    old = "https://desk.invalid/docs/view-42"
    current = dict(absent=[], origin=[old.replace("desk.", "other.")],
                   different=[old + "7"], unsafe=["https://desk.invalid/delete"], present=[old])[change]
    view = navigation(2, "overview")["orientation"]
    view["read_only_candidates"] = current[:]
    view["candidate_roles"] = {old: "identity_access"} if change == "present" else {}
    apply_page_hints(view, {sha256(url.encode()).digest(): "alert_triage" for url in
                            (old, "https://desk.invalid/delete", "https://other.invalid/docs/view-42")})
    assert view["read_only_candidates"] == current
    assert "rediscovered_roles" not in view
    assert "alert_triage" not in view["candidate_roles"].values()


@pytest.mark.parametrize("text", [
    "High alert open\n\t\tEventCode\tCount\n\t4625\t7",
    "High alert open", "Overview", "\t\tAlert ID\tSeverity\tState\n\trow-01\tHigh\tOpen\n\trow-02\tHigh\tinvalid",
    "\t\tAlert ID\tSeverity\tState\n\trow-01\tHigh\tOpen\n\t\tIdentity event\tAuthorized\n\tMFA disabled\tNo",
])
def test_ambiguous_or_unchecked_page_is_not_learned(text):
    from gabriel.identity.route_learning import observed_pages
    room = LocalRoom(uuid4())
    room.record(room.case, **navigation(1, "docs/view-42", text))
    assert list(observed_pages(room.samples, room.report).values()) == [None]


def test_followup_survives_unrelated_view_and_withdraws_on_replacement():
    from test_browser_table_facts import HEADER, ROW
    from gabriel.identity.local_investigation import coordinate
    from gabriel.identity.specialist_followups import outstanding

    room = LocalRoom(uuid4())
    start = navigation(1, "overview", HEADER + ROW, links=["backups", "monitoring"])
    start["orientation"]["supervision"] = room.plan(room.case, [], **start)
    room.record(room.case, **start)
    assert not room.report["model_used"]
    assert "telemetry_health" in browser_review.pending_roles(room.report)
    fresh = navigation(1, "details")
    plan = room.plan(room.case, [], **fresh)
    assert plan["continued_check"] and plan["lead"] == "telemetry_health"
    fresh["orientation"]["supervision"] = plan
    room.record(room.case, **fresh)
    report = coordinate(room.case, room.samples)
    assert report["specialist_followups"] == room.report["specialist_followups"]
    assert not report["model_used"]
    assert room.pending_routes("1")[0] == "https://desk.invalid/monitoring"
    assert not outstanding(report, "2", ["telemetry_health"])
    for check in report["specialist_followups"]:
        assert check["evidence"] == [start["evidence"]]
        for text in (build(room.run_id, room.samples, report, 2), browser_review.render("/case", report, 2)):
            assert check["question"] in text and "Edge-51" not in text
    room.record(room.case, **navigation(1, "overview", "Inventory"))
    assert not room.report["specialist_followups"]
    assert not room.pending_routes("1")
    room.close()
    assert not room.check_bindings


def test_stale_continuation_is_discarded_before_record():
    from test_browser_table_facts import HEADER, ROW

    room = LocalRoom(uuid4())
    room.record(room.case, **navigation(1, "overview", HEADER + ROW, links=["monitoring"]))
    later = navigation(1, "details")
    plan = room.plan(room.case, [], **later)
    assert plan["continued_check"]
    later["orientation"]["supervision"] = plan
    room.record(room.case, **navigation(1, "overview", "Inventory"))
    room.record(room.case, **later)
    assert not room.samples[-1]["routing"]
    assert not room.pending_routes("1")
    room.close()


def test_recovery_question_requires_both_views():
    from test_browser_table_facts import HEADER, ROW

    room = LocalRoom(uuid4())
    healthy = ROW.replace("01:00:00", "02:00:00").replace("degraded", "healthy").replace("\t900\t5", "\t30\t5")
    for page, row in (("overview", ROW), ("details", healthy)):
        room.record(room.case, **navigation(1, page, HEADER + row))
    for count in (2, 3):
        if count == 3:
            room.record(room.case, **navigation(1, "overview", "Inventory"))
        for text in (build(room.run_id, room.samples, room.report, count),
                     browser_review.render("/case", room.report, count)):
            assert ("Were missing events backfilled?" in text) == (count == 2)
            assert ("A missing finding does not establish resolution" in text) == (count == 3)
            assert "Edge-51" not in text
    room.close()


def test_prior_measurement_rebinds_to_new_case_view_only(monkeypatch):
    from gabriel.identity.specialist_followups import CaseQuestions
    from test_browser_table_facts import HEADER, ROW

    old = LocalRoom(uuid4())
    old.record(old.case, **navigation(1, "overview", HEADER + ROW))
    rows = [dict(s, source_label="prior") for s in old.samples]
    conn = SimpleNamespace(execute=lambda *args: SimpleNamespace(fetchall=lambda: rows))
    monkeypatch.setattr(browser_review, "read_view", lambda *args: args[-1])
    questions = CaseQuestions(old.case)
    pending = []
    prior = browser_review.previous_gaps(
        None, conn, SimpleNamespace(organization_id=uuid4()), old.case, "current",
        pending=pending, case_questions=questions,
    )
    fresh = LocalRoom(old.case)
    healthy = ROW.replace("01:00:00", "02:00:00").replace("degraded", "healthy").replace("\t900\t5", "\t30\t5")
    item = navigation(2, "overview", HEADER + healthy, links=["backups", "monitoring"])
    item["when"] = "2026-01-03T00:00:00Z"
    decision = fresh.plan(fresh.case, prior, pending=pending, case_questions=questions, **item)
    assert decision["lead"] == "telemetry_health"
    assert "Were missing events backfilled?" in decision["resume_question"]
    item["orientation"]["supervision"] = decision
    ordered = fresh.record(fresh.case, **item)
    assert ordered[1] == "https://desk.invalid/monitoring"
    assert not fresh.report["specialist_followups"]
    for text in (build(fresh.run_id, fresh.samples, fresh.report, 1),
                 browser_review.render("/case", fresh.report, 1)):
        assert "Prior case question" in text and decision["resume_question"] in text
        assert rows[0]["evidence"] not in text and "Edge-51" not in text
    fresh.close()
    old.close()


def test_recall_controls():
    from testing.gabriel_browser.case_recall_probe import all_roles, controls

    assert controls() == {"telemetry": 19, "alerts": 19}
    assert all_roles() == 13
