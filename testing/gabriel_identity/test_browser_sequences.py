"""Cross-view evidence trials with local, fictional identifiers."""
import json
from types import SimpleNamespace
from uuid import uuid4
import pytest
from gabriel.identity import browser_review
from gabriel.identity.local_investigation import LocalRoom, coordinate
from testing.gabriel_identity.test_local_investigation import record


def row(
    category,
    minute,
    trace="f3" * 16,
    *,
    host="desk-44",
    account="staff-08",
    outcome="Observed",
    key="trace.id",
):
    return f"\t\tComputer\tTimeGenerated\tAccountName\tEvent Type\tResult\t{key}\n\t{host}\t2026-01-01T07:{minute:02}:00Z\t{account}\t{category}\t{outcome}\t{trace}"


def script(room, trace="f3" * 16, key="Trace ID"):
    return [
        record(room, i, row(category, minute, trace, key=key))
        for i, (category, minute) in enumerate(
            [("Network", 12), ("File", 8), ("Logon", 1), ("Process", 5)], 1
        )
    ]


@pytest.mark.parametrize(
    "key,trace",
    [("trace.id", "fa" * 16), ("Trace ID", "aa" * 16), ("LogonId", "0x827AB")],
)
def test_order_scope_citations_and_reconstruction(key, trace):
    room = LocalRoom(uuid4())
    refs = script(room, trace, key)
    report = room.read(room.case, refs)
    brief = report["incident_brief"]
    (group,) = brief["sequences"]
    assert group["state"] == "ordered"
    assert brief["action"] == "Investigate sequence"
    assert [s["category"] for s in group["steps"]] == [
        "authentication",
        "process",
        "file",
        "network",
    ]
    assert [s["evidence"] for s in group["steps"]] == [[refs[i]] for i in (2, 3, 1, 0)]
    assert report["attack_status"] == "unknown"
    assert (
        coordinate(room.case, list(reversed(room.samples)))["incident_brief"] == brief
    )
    html = browser_review.render("/case", report, len(refs))
    assert "Investigation summary" in html
    for ref in refs:
        assert "/case/evidence/" + ref in html
    for value in (trace, "desk-44", "staff-08"):
        assert value.lower() not in (json.dumps(report) + html).lower()


def test_interleaved_trace_on_same_host_cannot_bridge_an_account():
    room = LocalRoom(uuid4())
    a = record(room, 1, row("Process", 1))
    b = record(room, 2, row("File", 4, "f4" * 16))
    c = record(room, 3, row("Network", 2, host="other-33"))
    assert not room.read(room.case, [a, b, c])["incident_brief"]
    d = record(room, 4, row("File", 8))
    (group,) = room.read(room.case, [a, b, c, d])["incident_brief"]["sequences"]
    assert group["evidence"] == [a, d]


@pytest.mark.parametrize(
    "change",
    [
        dict(minute=12, outcome="Blocked"),
        dict(minute=10, account="another-22"),
        dict(minute=32),
    ],
)
def test_late_counterevidence_withdraws_sequence_then_refresh_recovers(change):
    room = LocalRoom(uuid4())
    refs = script(room)
    prior = room.read(room.case, refs)["incident_brief"]
    late = record(room, 5, row("Network", **change))
    report = room.read(room.case, refs + [late])
    assert report["incident_brief"]["action"] == "Reconcile sources"
    (disputed,) = report["incident_brief"]["sequences"]
    assert disputed["state"] == "disputed" and not disputed["steps"]
    assert late in disputed["evidence"]
    assert report["event_questions"][0]["owner"] == "incident_scoping"
    replace = record(room, 5, "Overview")
    assert room.read(room.case, refs + [replace])["incident_brief"] == prior


def test_mirrors_do_not_inflate_steps_and_failed_actions_remain_visible():
    room = LocalRoom(uuid4())
    refs = script(room)
    refs.append(record(room, 5, row("Network", 12)))
    refs.append(record(room, 6, row("File", 14, outcome="Blocked")))
    brief = room.read(room.case, refs)["incident_brief"]
    (group,) = brief["sequences"]
    assert len(group["steps"]) == 5
    assert group["steps"][3]["evidence"] == [refs[0], refs[4]]
    assert "failed or was blocked" in group["detail"]
    assert group["steps"][-1]["outcome"] == "blocked"


@pytest.mark.parametrize(
    "key,value",
    [
        ("TraceId", "0" * 32),
        ("trace.id", "opaque"),
        ("Session ID", "Token-99001"),
        ("Logon ID", "0x3e7"),
        ("Logon ID", "0x0"),
        ("Trace ID", "ff" * 17),
    ],
)
def test_invalid_bindings_never_downgrade_to_label_match(key, value):
    room = LocalRoom(uuid4())
    refs = script(room, value, key)
    report = room.read(room.case, refs)
    assert not report["incident_brief"] and not report["priorities"]
    assert not any(sample["reported_events"] for sample in room.samples)


def test_prior_run_passes_unresolved_roles_without_prior_case_text(monkeypatch):
    room = LocalRoom(uuid4())
    refs = script(room)
    refs.append(record(room, 5, "Telemetry missing"))
    refs.append(
        record(room, 6, "\t\tIdentity Event\tAuthorized\n\tPrivilege grant\tNo")
    )
    brief = room.read(room.case, refs)["incident_brief"]
    assert brief["action"] == "Prompt review" and brief["evidence"] == [refs[-1]]
    assert brief["coverage_gap"]
    conn = SimpleNamespace(
        execute=lambda *args: SimpleNamespace(
            fetchall=lambda: [dict(item, source_label="old") for item in room.samples]
        )
    )
    monkeypatch.setattr(browser_review, "read_view", lambda *args: args[-1])
    pending = []
    browser_review.previous_gaps(
        None,
        conn,
        SimpleNamespace(organization_id=uuid4()),
        room.case,
        "new",
        pending=pending,
    )
    assert pending == ["identity_access", "threat_hunting", "telemetry_health"]


def test_shared_program_cannot_link_distinct_accounts():
    room = LocalRoom(uuid4())
    a = record(room, 1, row("Process", 1, "viewer.exe", key="ProcessName"))
    b = record(
        room, 2, row("File", 2, "viewer.exe", key="ProcessName", account="staff-17")
    )
    assert not room.read(room.case, [a, b])["event_questions"]
    c = record(room, 2, row("File", 2, "viewer.exe", key="ProcessName"))
    assert room.read(room.case, [a, c])["event_questions"]


def test_shuffled_concurrent_traces_with_one_late_correction():
    """Grade against the generated source order, without supplying it to the room."""
    import os
    import random

    seed = int(os.environ.get("GABRIEL_SEQUENCE_SEED", "4171"))
    rng = random.Random(seed)
    for trial in range(32):
        room = LocalRoom(uuid4())
        inputs = {str(uuid4()): [] for _ in range(6)}
        expected = {}
        for _ in range(rng.randint(2, 4)):
            trace = "%032x" % rng.getrandbits(128)
            categories = rng.sample(["Logon", "Process", "File", "Network"], 3)
            times = sorted(rng.sample(range(16), 3))
            chain = []
            for minute, category, ref in zip(times, categories, rng.sample(list(inputs), 3)):
                outcome = rng.choice(["Blocked", "Observed", "Failed", "Succeeded"])
                normalized = {"Failed": "failure", "Succeeded": "success"}
                chain.append((ref, normalized.get(outcome, outcome.lower())))
                inputs[ref].append(row(category, minute, trace, outcome=outcome))
            expected[trace] = tuple(chain)
        refs = []
        for tab, (ref, rows) in enumerate(inputs.items(), 1):
            if rows:
                rng.shuffle(rows)
                table = rows[0] + "".join("\n" + r.split("\n")[1] for r in rows[1:])
                refs.append(record(room, tab, table, evidence=ref))

        def check(action):
            brief = room.read(room.case, refs)["incident_brief"]
            assert brief["action"] == action, (seed, trial)
            ordered = [
                tuple((s["evidence"][0], s["outcome"]) for s in group["steps"])
                for group in brief["sequences"]
                if group["state"] == "ordered"
            ]
            assert sorted(ordered) == sorted(expected.values()), (seed, trial)
            return brief

        check("Investigate sequence")
        target = rng.choice(list(expected))
        withdrawn = expected.pop(target)
        late = record(room, 13, row("File", 8, target, account="staff-97"))
        refs.append(late)
        brief = check("Reconcile sources")
        (dispute,) = [g for g in brief["sequences"] if g["state"] == "disputed"]
        assert set(dispute["evidence"]) == {late, *(ref for ref, _ in withdrawn)}


def test_full_timeline_and_late_success_after_block():
    from gabriel.identity.investigation_report import build
    from test_device_review import navigation

    room = LocalRoom(uuid4())
    room.record(room.case, **navigation(7, "overview", links=["audit", "backups"]))
    # Arrival order is reversed. Both ends of the chain must remain visible.
    last = record(room, 2, row("Logon", 15, outcome="Success"))
    events = [row("Process", minute) for minute in range(1, 15)]
    initial = record(room, 1, "\n".join(events + [row("Logon", 0, outcome="Blocked")]))
    brief = room.report["incident_brief"]
    assert brief["action"] == "Check later successes"
    (group,) = brief["sequences"]
    assert group["omitted"] == 4 and len(group["steps"]) == 12
    assert group["steps"][0]["outcome"] == "blocked" and group["steps"][-1]["outcome"] == "success"
    (check,) = group["outcome_checks"]
    assert check["owner"] == "identity_access" and check["evidence"] == [initial, last]
    assert "operations may differ" in check["summary"]
    assert "https://desk.invalid/audit" in room.pending_routes(7)
    html = browser_review.render("/case", room.report, 3)
    assert "4 intervening event times" in html and check["summary"] in html
    text = build(room.run_id, room.samples, room.report, 3)
    for minute in range(16):
        assert f"07:{minute:02}:00Z · " in text
    assert "Validated activity rows 15" in text
    assert "event times omitted" not in text and "staff-08" not in text
    # A late contradictory observation withdraws the inferred question.
    record(room, 3, row("Logon", 15, outcome="Failure"))
    assert room.report["incident_brief"]["action"] == "Reconcile sources"
    assert not any(q.get("outcome_change") for q in room.report["event_questions"])
    assert "https://desk.invalid/audit" not in room.pending_routes(7)


@pytest.mark.parametrize("category,owner", [
    ("Logon", "identity_access"), ("Network", "threat_hunting"),
    ("Process", "threat_hunting"), ("File", "dfir_evidence"),
])
def test_outcome_change_needs_shared_session_and_matching_activity(category, owner):
    room = LocalRoom(uuid4())
    first = record(room, 1, row(category, 2, outcome="Failure"))
    record(room, 2, row("Network" if category != "Network" else "File", 3, outcome="Success"))
    record(room, 3, row(category, 4, trace="ab"*16, outcome="Success"))
    record(room, 4, row(category, 6, outcome="Observed"))
    assert not any(q.get("outcome_change") for q in room.report["event_questions"])
    last = record(room, 5, row(category, 8, outcome="Success"))
    checks = [q for q in room.report["event_questions"] if q.get("outcome_change")]
    assert len(checks) == 1 and checks[0]["owner"] == owner
    assert checks[0]["evidence"] == [first, last]
    assert room.report["attack_status"] == "unknown"


def test_supervisor_receives_only_a_fixed_outcome_category(monkeypatch):
    from gabriel.identity import hermes_dispatch
    from test_device_review import navigation

    room = LocalRoom(uuid4())
    record(room, 1, row("Logon", 1, outcome="Blocked"))
    record(room, 2, row("Network", 3))
    record(room, 3, row("Logon", 6, outcome="Success"))
    seen = []

    def choose(root, packet, cancelled):
        if "options" not in packet:
            return None
        hermes_dispatch.validated(packet)
        seen.append(packet["outcome_change"])
        assert not any(value in json.dumps(packet) for value in ("desk-44", "staff-08", "2026-", "f3"*16))
        for change in (dict(outcome_change="free text"), dict(outcome_change=[]),
                       dict(conflict=True), dict(pending=[]), dict(evidence_only=True),
                       dict(outcome_change="file")):
            with pytest.raises(ValueError):
                hermes_dispatch.validated({**packet, **change})
        return "identity_access"

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    view = navigation(4, "overview", links=["audit", "backups"])
    assert room.plan(room.case, [], **view)["lead"] == "identity_access"
    assert seen == ["authentication"]


@pytest.mark.parametrize("second", ["other.exe", None])
def test_distinct_or_missing_program_does_not_imply_retry(second):
    room = LocalRoom(uuid4())

    def program(minute, outcome, label):
        table = row("Process", minute, outcome=outcome)
        if not label:
            return table
        return table.replace("\n", "\tProcessName\n") + "\t" + label

    record(room, 1, program(0, "Blocked", "viewer.exe"))
    record(room, 2, row("Network", 1))
    record(room, 3, program(2, "Success", second))
    (group,) = room.report["incident_brief"]["sequences"]
    assert group["state"] == "ordered"
    assert not group.get("outcome_checks")


def test_late_dispute_invalidates_inflight_category(monkeypatch):
    from gabriel.identity import hermes_dispatch
    from test_device_review import navigation

    room = LocalRoom(uuid4())
    record(room, 1, row("Logon", 1, outcome="Blocked"))
    record(room, 2, row("Network", 3))
    record(room, 3, row("Logon", 6, outcome="Success"))

    def choose(root, packet, cancelled):
        if "options" not in packet:
            return None
        assert packet["outcome_change"] == "authentication"
        record(room, 5, row("Logon", 6, outcome="Failure"))
        return "identity_access"

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    view = navigation(4, "overview", links=["audit", "backups"])
    decision = room.plan(room.case, [], **view)
    assert not decision["lead"] and not decision.get("pending")


def test_open_comparison_precedes_unrelated_lead(monkeypatch):
    from gabriel.identity import hermes_dispatch
    from test_device_review import navigation

    room = LocalRoom(uuid4())
    record(room, 1, row("Logon", 1, outcome="Blocked"))
    record(room, 2, row("Network", 3))
    record(room, 3, row("Logon", 6, outcome="Success"))
    monkeypatch.setattr(hermes_dispatch, "request", lambda *args: "recovery_learning")
    view = navigation(4, "overview", links=["backups", "audit"])
    plan = room.plan(room.case, [], **view)
    assert plan["lead"] == "recovery_learning"
    view["orientation"]["supervision"] = plan
    assert room.record(room.case, **view)[1] == "https://desk.invalid/audit"


def test_console_order_cannot_change_fixed_review_prompt(tmp_path):
    from threading import Thread, Event
    from gabriel.identity import hermes_dispatch

    received = []

    def choose(options, summary, check):
        received.append((options, summary))
        return options.index("delegate identity_access")

    stop = Event()
    thread = Thread(target=hermes_dispatch.serve, args=(tmp_path, SimpleNamespace(choose=choose), stop))
    thread.start()
    try:
        roles = sorted(hermes_dispatch.ROLES)
        for order in (roles, roles[::-1]):
            packet = dict(options=order, pending=["identity_access"], gaps=[], prior=[],
                          last=[], conflict=False, outcome_change="authentication")
            assert hermes_dispatch.request(tmp_path, packet, lambda: False, timeout=3) == "identity_access"
        assert received[0] == received[1]
    finally:
        stop.set()
        thread.join(timeout=3)


@pytest.mark.parametrize("same_tab", [True, False])
def test_authentication_only_comparison(same_tab):
    room = LocalRoom(uuid4())
    first = record(room, 1, row("Logon", 2, outcome="Blocked"))
    tab = 1 if same_tab else 2
    last = record(room, tab, row("Logon", 8, outcome="Success"), page="audit")
    (check,) = [q for q in room.report["event_questions"] if q.get("outcome_change")]
    assert check["evidence"] == [first, last]
    assert room.report["attack_status"] == "unknown"
    record(room, tab, row("Logon", 8, outcome="Failure"))
    assert not any(q.get("outcome_change") for q in room.report["event_questions"])


def operation(minute=7, key="op-AZ841", decision=None, **fields):
    header, value = row("Logon", minute, outcome="Success", **fields).split("\n")
    header += "\tOperation ID"
    value += "\t" + key
    if decision is not None:
        header += "\tAuthorized"
        value += "\t" + decision
    return header + "\n" + value


def comparisons(room):
    return [q for q in room.report["event_questions"] if q.get("outcome_change")]


@pytest.mark.parametrize("decision,owner,action", [
    ("Yes", "dfir_evidence", "Verify approval provenance"),
    ("No", "alert_triage", "Prompt review"),
    ("Unknown", "telemetry_health", "Check later successes"),
])
def test_decision_reassigns_and_cites_matching_operation(decision, owner, action):
    from gabriel.identity.investigation_report import build
    room = LocalRoom(uuid4())
    first = record(room, 1, row("Logon", 2, outcome="Blocked"))
    audit = record(room, 3, operation(decision=decision))
    assert not comparisons(room)
    assert not room.samples[-1]["reported_events"]
    success = record(room, 2, operation())
    (check,) = comparisons(room)
    assert check["owner"] == owner
    assert check["evidence"] == [first, success, audit]
    assert room.report["incident_brief"]["action"] == action
    assert room.report["attack_status"] == "unknown"
    report = build(room.run_id, room.samples, room.report, 3)
    assert check["summary"] in report and "[1, 2, 3]" in report
    assert "op-AZ841" not in report and "staff-08" not in report
    record(room, 3, "Overview")
    assert comparisons(room)[0]["outcome_change"] == "authentication"


@pytest.mark.parametrize("change", [
    dict(key="op-az841"), dict(account="other-user"), dict(host="desk-45"),
    dict(trace="ab"*16), dict(minute=8),
])
def test_near_match_cannot_assign_authorization(change):
    room = LocalRoom(uuid4())
    record(room, 1, row("Logon", 2, outcome="Blocked"))
    record(room, 2, operation())
    wrong = record(room, 3, operation(decision="No", **change))
    (check,) = comparisons(room)
    assert check["outcome_change"] == "authentication"
    assert wrong not in check["evidence"]


def test_disagreement_and_incomplete_authorization_withdraw_approval():
    room = LocalRoom(uuid4())
    record(room, 1, row("Logon", 2, outcome="Blocked"))
    record(room, 2, operation())
    yes = record(room, 3, operation(decision="Yes"))
    record(room, 4, operation(decision="invalid"))
    assert comparisons(room)[0]["outcome_change"] == "incomplete_records"
    no = record(room, 4, operation(decision="No"))
    (check,) = comparisons(room)
    assert check["outcome_change"] == "conflicting_records"
    assert {yes, no} <= set(check["evidence"])
    assert room.report["incident_brief"]["action"] == "Reconcile sources"


def test_later_approval_does_not_hide_earlier_denial():
    room = LocalRoom(uuid4())
    record(room, 1, row("Logon", 2, outcome="Blocked"))
    record(room, 2, operation())
    denied = record(room, 3, operation(decision="No"))
    record(room, 4, row("Logon", 8, outcome="Failure"))
    record(room, 5, operation(9, "op-009"))
    approved = record(room, 6, operation(9, "op-009", "Yes"))
    first, second = comparisons(room)
    assert first["state"] == "prompt_review" and second["state"] == "reported_approved"
    assert denied in first["evidence"] and approved not in first["evidence"]
    assert room.report["incident_brief"]["action"] == "Prompt review"


@pytest.mark.parametrize("actual,opinion,action", [
    ("Yes", "escalate", "Review model disagreement"),
    ("No", "verify", "Prompt review"),
    ("No", "escalate", "Prompt review"),
])
def test_operation_model_advice_bound_to_current_records(monkeypatch, actual, opinion, action):
    from gabriel.identity import hermes_dispatch
    from gabriel.identity.investigation_report import build
    from test_device_review import navigation

    room = LocalRoom(uuid4())
    room.queue = "synthetic"
    record(room, 1, row("Logon", 2, outcome="Blocked"))
    record(room, 2, operation())
    asked = []

    def choose(root, packet, cancelled):
        if "operation_observation" in packet:
            hermes_dispatch.validated(packet)
            asked.append(packet)
            return opinion
        return None

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    view = navigation(3, "audit", operation(decision=actual))
    view["orientation"]["supervision"] = room.plan(room.case, [], **view)
    room.record(room.case, **view)
    (check,) = comparisons(room)
    assert asked == [{"operation_observation": check["outcome_change"]}]
    assert check["model_action"] == opinion
    assert room.report["incident_brief"]["action"] == action
    assert "operation_assessments" not in json.dumps(room.report)
    report = build(room.run_id, room.samples, room.report, 3)
    assert ("Model disagreement" in report) == (not check["agreement"])
    assert "Gabriel’s recommendation" in report
    record(room, 4, operation(decision="No" if actual == "Yes" else "Yes"))
    assert "model_action" not in comparisons(room)[0]
    assert "Gabriel’s recommendation" not in build(room.run_id, room.samples, room.report, 4)


def test_operation_model_packet_rejects_content():
    from gabriel.identity import hermes_dispatch
    for value in ([], "No", {"case": "identifier"}, "approval_record\nextra"):
        with pytest.raises(ValueError):
            hermes_dispatch.validated(dict(operation_observation=value))
    with pytest.raises(ValueError):
        hermes_dispatch.validated(dict(operation_observation="approval_record", account="staff"))


def test_second_success_requires_its_own_authority():
    room = LocalRoom(uuid4())
    record(room, 1, row("Logon", 2, outcome="Blocked"))
    record(room, 2, operation())
    record(room, 3, operation(decision="Yes"))
    record(room, 4, operation(8, "other-id"))
    denied = record(room, 5, operation(8, "other-id", "No"))
    first, second = comparisons(room)
    assert first["state"] == "prompt_review" and denied in first["evidence"]
    assert second["state"] == "reported_approved"


def test_simultaneous_successes_keep_separate_audit_citations():
    room = LocalRoom(uuid4())
    first = record(room, 1, row("Logon", 2, outcome="Blocked"))
    one = record(room, 2, operation())
    two = record(room, 3, operation(key="second-op"))
    yes = record(room, 4, operation(decision="Yes"))
    no = record(room, 5, operation(key="second-op", decision="No"))
    denied, approved = comparisons(room)
    assert denied["evidence"] == [first, two, no]
    assert approved["evidence"] == [first, one, yes]
    assert room.report["incident_brief"]["action"] == "Prompt review"


@pytest.mark.parametrize("change", [
    dict(account="Staff-08"), dict(key="op-az841"), dict(minute=8),
    dict(trace="cd"*16), dict(host="desk-45"), dict(case=True), dict(program=True),
])
def test_prior_question_needs_exact_fresh_operation(change):
    from test_device_review import navigation
    old = LocalRoom(uuid4())
    record(old, 1, row("Logon", 1, outcome="Blocked"))
    record(old, 2, operation())
    states = {}
    report = coordinate(old.case, old.samples, operation_states=states)
    assert list(states.values()) == [True]
    assert "identity_access" not in browser_review.pending_roles(report)
    old.close()
    room = LocalRoom(uuid4() if change.get("case") else old.case)
    if change.get("program"):
        content = operation().replace("\n", "\tProcessName\n") + "\tviewer.exe"
    else:
        content = operation(**{k: v for k, v in change.items() if k != "case"})
    view = navigation(3, "overview", content, ["backups", "audit"])
    plan = room.plan(room.case, [], operations=set(states), **view)
    assert "operation_positions" not in plan
    view["orientation"]["supervision"] = plan
    room.record(room.case, **view)
    assert not comparisons(room) and not room.pending_routes("3")


def test_active_operation_question_expires_with_replaced_source():
    from test_device_review import navigation
    old = LocalRoom(uuid4())
    record(old, 1, row("Logon", 1, outcome="Failure"))
    record(old, 2, operation())
    states = {}
    coordinate(old.case, old.samples, operation_states=states)
    old.close()
    room = LocalRoom(old.case)
    routes = navigation(4, "overview", "Inventory", ["audit", "backups"])
    room.record(room.case, **routes)
    view = navigation(5, "events", operation())
    view["orientation"]["supervision"] = room.plan(room.case, [], operations=set(states), **view)
    room.record(room.case, **view)
    assert room.pending_routes("4") == ["https://desk.invalid/audit"]
    assert comparisons(room)[0]["evidence"] == [view["evidence"]]
    room.record(room.case, **navigation(5, "events", operation(key="new-op")))
    assert not comparisons(room) and not room.pending_routes("4")


def test_audit_leaf_cannot_reopen_unrelated_route_after_dispute(monkeypatch):
    from gabriel.identity import hermes_dispatch
    from test_device_review import navigation
    room = LocalRoom(uuid4())
    record(room, 1, row("Logon", 1, outcome="Blocked"))
    record(room, 2, operation())
    room.record(room.case, **navigation(3, "overview", links=["audit", "backups", "alerts"]))
    room.authorize("3", "https://desk.invalid/audit")
    monkeypatch.setattr(hermes_dispatch, "request", lambda *args: "recovery_learning")
    leaf = navigation(3, "audit", operation(decision="No"))
    leaf["orientation"]["supervision"] = room.plan(room.case, [], **leaf)
    room.record(room.case, **leaf)
    assert comparisons(room)[0]["owner"] == "alert_triage"
    record(room, 4, row("Logon", 7, outcome="Failure"))
    assert not comparisons(room)
    assert not room.pending_routes("3")


def test_prompt_does_not_hide_disputed_transfer_evidence():
    from gabriel.identity.browser_sequences import brief

    alert = dict(state="prompt_review", evidence=["urgent"])
    mismatch = dict(state="disputed", evidence=["sender", "receiver", "urgent"])
    decision = brief([], [alert], [mismatch], deliveries=[mismatch])
    assert decision["action"] == "Prompt review"
    assert "Reconcile sources" in decision["detail"]
    assert "do not establish delivery" in decision["detail"]
    assert decision["evidence"] == ["urgent", "sender", "receiver"]
    assert brief([], [], [mismatch], deliveries=[mismatch])["action"] == "Reconcile sources"
    assert "disputed" not in brief([], [alert], [])["detail"]
