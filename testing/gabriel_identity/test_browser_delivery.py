"""Blind to labels, the room sees only simulated audit tables."""
from uuid import uuid4
import pytest
from gabriel.identity.local_investigation import LocalRoom
from test_local_investigation import record
from test_investigation_report import render


def row(role, state, minute=3, size="120", key="Job45", scope="external"):
    return (
        "\t\tTimeGenerated\tOrigin host\tTransfer ID\tObject ID\tDestination ID\tDestination scope\tRecord type\tResult\tBytes\tAccountName\n\t"
        + "\t".join(
            [
                f"2026-01-01T09:{minute:02d}:00Z",
                "node-52",
                key,
                "item-112",
                "store-45",
                scope,
                role,
                state,
                size,
                "actor-19",
            ]
        )
    )


def test_delivery_revoked_by_late_conflict():
    room = LocalRoom(uuid4())
    key = uuid4().hex
    record(room, 1, row("receiver", "received", 5, key=key))
    assert room.report["event_questions"][0]["owner"] == "threat_hunting"
    record(room, 2, row("approval", "denied", 1, "0", key))
    assert room.report["deliveries"][0]["state"] == "unconfirmed"
    record(room, 3, row("sender", "sent", key=key))
    assert room.report["incident_brief"]["action"] == "Prompt review"
    report = render(room)
    for text in (
        "matching delivery (external scope)",
        "Receiver [1]",
        "Approval [2]",
        "Sender [3]",
    ):
        assert text in report
    for text in (key, "node-52", "item-112", "actor-19", "store-45"):
        assert text not in report and text not in str(room.report)
    assert sum(len(s["reported_events"]) for s in room.samples) == 1
    record(room, 4, row("sender", "blocked", key=key))
    assert room.report["incident_brief"]["action"] == "Reconcile sources"
    assert "matching delivery" not in render(room)


@pytest.mark.parametrize(
    "data,expected",
    [
        (row("receiver", "received", 2), "disputed"),
        (row("receiver", "received", 22), "unconfirmed"),
        (row("receiver", "received", 5, "119"), "disputed"),
        (row("receiver", "received", 5, scope="internal"), "disputed"),
        (row("receiver", "received", 5).replace("actor", "Actor"), "disputed"),
        (row("receiver", "received", 5).replace("item", "Item"), "disputed"),
        (row("receiver", "received", 5, key="job45"), "unconfirmed"),
        (row("receiver", "rejected", 5), "interrupted"),
        (row("receiver", "received", 5, "0"), "incomplete"),
        (row("receiver", "received", 5, key="redacted"), "incomplete"),
        (row("receiver", "received", 5).replace("2026", "2030"), "incomplete"),
        (row("receiver", "received", 5) + "\n\tbad\trow", "incomplete"),
        (
            row("receiver", "received", 5) + "\n" + row("approval", "denied", 6, "0"),
            "disputed",
        ),
    ],
)
def test_no_unjustified_escalation(data, expected):
    room = LocalRoom(uuid4())
    record(room, 1, row("sender", "sent"))
    record(room, 2, data)
    assert room.report["deliveries"][0]["state"] == expected
    assert "matching delivery" not in render(room)
    assert not any(p["state"] == "prompt_review" for p in room.report["priorities"])


def test_same_tab_insufficient_and_internal_approval():
    room = LocalRoom(uuid4())
    receiver = row("receiver", "received", 6, scope="internal")
    record(room, 1, row("sender", "sent", scope="internal") + "\n" + receiver)
    assert room.report["deliveries"][0]["state"] == "unconfirmed"
    record(room, 2, receiver)
    assert room.report["event_questions"][0]["owner"] == "identity_access"
    record(room, 3, row("approval", "approved", 1, "0", scope="internal"))
    assert "matching delivery (internal scope)" in render(room)
    assert room.report["deliveries"][0]["authority"] == "approved"


def test_supervisor_only_receives_fixed_transfer_states():
    from gabriel.identity.hermes_dispatch import validated, TRANSFER_GUIDANCE

    packet = dict(
        options=["threat_hunting"], gaps=[], prior=[], last=[], conflict=False
    )
    for state in TRANSFER_GUIDANCE:
        assert validated(dict(packet, transfer=state))["transfer"] == state
    for raw in (["unconfirmed"], None, "actor-19", "sent", "reported_delivery extra"):
        with pytest.raises(ValueError):
            validated(dict(packet, transfer=raw))


def test_losing_a_contradiction_does_not_upgrade_the_remaining_claims():
    from gabriel.identity import browser_delivery
    from gabriel.identity.local_investigation import update_views

    room = LocalRoom(uuid4())
    record(room, 1, row("sender", "blocked"))
    record(room, 2, row("sender", "sent"))
    record(room, 3, row("receiver", "received", 5))
    samples = room.samples
    for i in range(22):
        sample = dict(
            samples[0],
            page=str(i),
            evidence=str(uuid4()),
            transfers=[dict(samples[0]["transfers"][0], key=str(uuid4()))],
        )
        samples = update_views(samples, sample)
    assert len(samples) == 24
    assert room.samples[0] not in samples
    assert {d["state"] for d in browser_delivery.assess(samples)} == {"incomplete"}


@pytest.mark.parametrize("seed", range(13))
def test_shuffled_manifests(seed):
    """Six independent rooms per permutation. Labels remain in the grader."""
    from random import Random

    rng = Random(seed)
    for outcome, approval, expected in [
        ("received", "denied", "reported_delivery"),
        ("received", "approved", "reported_delivery"),
        ("rejected", "denied", "interrupted"),
        ("short", "denied", "disputed"),
        ("other", "denied", "unconfirmed"),
        ("missing", "unknown", "unconfirmed"),
    ]:
        room = LocalRoom(uuid4())
        key = uuid4().hex
        amount = rng.randrange(100, 10000000)
        minute = rng.randrange(4, 40)
        records = [
            row("sender", "sent", minute, str(amount), key),
            row("approval", approval, minute - 2, "0", key),
        ]
        if outcome != "missing":
            records.append(
                row(
                    "receiver",
                    "rejected" if outcome == "rejected" else "received",
                    minute + rng.randrange(1, 16),
                    str(amount - int(outcome == "short")),
                    key if outcome != "other" else uuid4().hex,
                )
            )
        rng.shuffle(records)
        for tab, table in enumerate(records, 1):
            labels, values = table.splitlines()
            columns = list(zip(labels.strip().split("\t"), values.strip().split("\t")))
            rng.shuffle(columns)
            content = (
                "\t\t"
                + "\t".join(x for x, _ in columns)
                + "\n\t"
                + "\t".join(y for _, y in columns)
            )
            record(room, tab, content)
        assert {x["state"] for x in room.report["deliveries"]} == {expected}
        assert any(
            p["state"] == "prompt_review" for p in room.report["priorities"]
        ) == (approval == "denied" and outcome == "received")
        assert key not in render(room)
        room.close()


@pytest.mark.parametrize(
    "permission,choice,action,agreed",
    [
        ("approved", "scope", "Verify approved scope", True),
        ("denied", "escalate", "Prompt review", True),
        ("unknown", "authority", "Verify authorization", True),
        ("denied", "scope", "Prompt review", False),
        ("approved", "escalate", "Review model disagreement", False),
        ("unknown", "invalid", "Verify authorization", None),
    ],
)
def test_recommendation_is_cited_and_revocable(
    monkeypatch, permission, choice, action, agreed
):
    from gabriel.identity import hermes_dispatch
    from test_browser_timing import capture

    room = LocalRoom(uuid4())
    refs = [record(room, 1, row("sender", "sent"))]
    if permission != "unknown":
        refs.append(record(room, 2, row("approval", permission, 1, "0")))
    values = capture(room, "unused", 4, "Observed")
    values["content"] = row("receiver", "received", 5)
    packets = []

    def request(root, packet, cancelled):
        hermes_dispatch.validated(packet)
        if "disposition" in packet:
            packets.append(packet)
            return choice
        return None

    monkeypatch.setattr(hermes_dispatch, "request", request)
    plan = room.plan(room.case, [], **values)
    assert packets == [
        dict(
            disposition=dict(
                sender="sent", receiver="received", bytes="same", approval=permission
            )
        )
    ]
    values["orientation"]["supervision"] = plan
    room.record(room.case, **values)
    (group,) = room.report["deliveries"]
    assert group.get("agreement") is agreed
    assert group.get("followup_owner") == (
        "dfir_evidence"
        if agreed is False
        else {
            "escalate": "response_remediation",
            "scope": "incident_scoping",
            "authority": "identity_access",
        }.get(choice)
    )
    assert "transfer_review" not in str(room.report)
    assert room.report["incident_brief"]["action"] == action
    assert set(room.report["incident_brief"]["evidence"]) == set(
        refs + [values["evidence"]]
    )
    assert ("Model disagreement" in render(room)) == (agreed is False)
    assert ("Local model recommendation" in render(room)) == (agreed is not None)
    record(room, 4, row("receiver", "received", 5, "121"))
    assert "Local model recommendation" not in render(room)
    assert room.report["incident_brief"]["action"] == "Reconcile sources"


def test_disposition_rejects_free_text_and_extra_fields():
    from gabriel.identity.hermes_dispatch import validated

    packet = dict(sender="sent", receiver="received", approval="unknown", bytes="same")
    for bad in [
        None,
        [],
        {},
        dict(packet, sender="actor-19"),
        dict(packet, bytes=123),
        dict(packet, host="example"),
        dict(packet, approval=["approved"]),
    ]:
        with pytest.raises(ValueError):
            validated(dict(disposition=bad))


def test_cancellation_discards_advice():
    from gabriel.identity import browser_delivery

    room = LocalRoom(uuid4())
    record(room, 1, row("sender", "sent"))
    record(room, 2, row("receiver", "received", 5))
    assert (
        browser_delivery.decide(
            room.report["deliveries"],
            room.samples,
            lambda *_: "authority",
            lambda: True,
        )
        is None
    )


@pytest.mark.parametrize(
    "error",
    [
        "unbound",
        "wrong_type",
        "extra",
        "invalid_action",
        "invalid_permission",
        "old_binary",
        "oversize",
        None,
    ],
)
def test_native_receipt_must_match_before_permission_review(monkeypatch, error):
    import json
    import subprocess
    from gabriel.identity import browser_delivery

    calls = []

    def reply(cmd, **kwargs):
        calls.append(kwargs["input"])
        if len(calls) == 1:
            answer = dict(
                receipt="received", sent=True, equal=True, recommendation="permission"
            )
            if error == "unbound":
                answer["receipt"] = "rejected"
            if error == "wrong_type":
                answer["sent"] = 1
            if error == "extra":
                answer["extra"] = "raw"
            if error == "invalid_action":
                answer["recommendation"] = "scope"
            if error == "old_binary":
                answer = 0
            if error == "oversize":
                answer["extra"] = "x" * 600
        else:
            answer = dict(
                permission="approved" if error == "invalid_permission" else "denied",
                recommendation="escalate",
            )
        return subprocess.CompletedProcess(cmd, 0, stdout=json.dumps(answer))

    monkeypatch.setattr(subprocess, "run", reply)
    values = dict(sender="sent", receiver="received", approval="denied", bytes="same")
    if error:
        with pytest.raises(ValueError):
            browser_delivery.propose("model", values, lambda: None)
    else:
        assert browser_delivery.propose("model", values, lambda: None) == "escalate"
    assert len(calls) == (2 if error in {None, "invalid_permission"} else 1)
    assert "denied" not in calls[0]


def test_native_closing_decision_cannot_bypass_receipt_conflict(monkeypatch):
    import subprocess
    from gabriel.identity import browser_delivery

    calls = []

    def propose(cmd, **kwargs):
        calls.append(kwargs["input"])
        return subprocess.CompletedProcess(
            cmd,
            0,
            stdout='{"sent":true,"receipt":"received","equal":false,"recommendation":"permission"}',
        )

    monkeypatch.setattr(subprocess, "run", propose)
    values = dict(
        sender="sent", receiver="received", approval="approved", bytes="different"
    )
    with pytest.raises(ValueError):
        browser_delivery.propose("model", values, lambda: None)
    assert len(calls) == 1


def test_new_receipt_redirects_only_contributing_tabs_until_withdrawal(monkeypatch):
    from gabriel.identity import hermes_dispatch
    from test_browser_timing import capture

    room = LocalRoom(uuid4())
    for tab, content in [("one", row("sender", "sent")), ("other", "Overview")]:
        values = capture(room, "unused", 4, "Observed")
        values.update(lease=tab, content=content)
        room.record(room.case, **values)
    assert room.pending_routes("one") == []
    values = capture(room, "unused", 4, "Observed")
    values["content"] = row("receiver", "received", 5)
    monkeypatch.setattr(
        hermes_dispatch,
        "request",
        lambda root, packet, cancelled: "authority"
        if "disposition" in packet
        else None,
    )
    values["orientation"]["supervision"] = room.plan(room.case, [], **values)
    room.record(room.case, **values)
    audit = values["orientation"]["read_only_candidates"][0]
    assert room.pending_routes("one") == [audit]
    assert room.pending_routes("other") == []
    assert room.report["deliveries"][0]["followup_owner"] == "identity_access"
    record(room, 4, row("sender", "failed"))
    assert room.pending_routes("one") == []
    assert "followup_owner" not in room.report["deliveries"][0]


@pytest.mark.parametrize(
    "result",
    [
        "denied",
        "approved",
        "unknown",
        "unrelated",
        "empty",
        "conflict",
        "wrong_page",
        "no_hint",
        "stale",
    ],
)
def test_authorization_question_closes_only_on_bound_audit(monkeypatch, result):
    from gabriel.identity import hermes_dispatch
    from gabriel.identity.local_investigation import coordinate
    from test_browser_timing import capture

    room = LocalRoom(uuid4())

    def visit(tab, content, page="security"):
        values = capture(room, "unused", 4, "Observed")
        values.update(lease=tab, content=content)
        orientation = values["orientation"]
        orientation["source_url"] = (
            orientation["source_url"].rsplit("/", 1)[0] + "/" + page
        )
        orientation["supervision"] = room.plan(room.case, [], **values)
        room.record(room.case, **values)
        return values["evidence"]

    def request(root, packet, cancelled):
        if "disposition" in packet:
            return {"approved": "scope", "denied": "escalate", "unknown": "authority"}[
                packet["disposition"]["approval"]
            ]

    monkeypatch.setattr(hermes_dispatch, "request", request)
    start = visit("first", row("sender", "sent"))
    end = visit("second", row("receiver", "received", 5))
    audit = capture(room, "x", 1, "Observed")["orientation"]["read_only_candidates"][0]
    if result != "no_hint":
        assert audit in room.pending_routes("first")
    if result == "stale":
        record(room, 5, row("sender", "blocked"))
    room.authorize("first", audit)
    value = row(
        "approval", result if result in ("approved", "unknown") else "denied", 1, "0"
    )
    if result == "unrelated":
        value = value.replace("Job45", "Job49")
    if result == "empty":
        value = "Audit overview"
    returned = visit("first", value, "traffic" if result == "wrong_page" else "audit")
    if result in ("no_hint", "wrong_page", "stale"):
        assert room.report["authorization_checks"] == []
        return
    if result == "conflict":
        conflict = record(room, 5, row("approval", "approved", 1, "0"))
    checks = room.report["authorization_checks"]
    assert coordinate(room.case, room.samples)["authorization_checks"] == checks
    (check,) = checks
    assert check["requested"] == [start, end] and check["returned"] == returned
    assert check["state"] == {
        "approved": "approved",
        "denied": "denied",
        "conflict": "withheld",
    }.get(result, "unanswered")
    if result == "conflict":
        assert conflict in check["evidence"]
    if result in ("unrelated", "empty"):
        assert returned not in room.report["incident_brief"]["evidence"]
    assert "Identity follow-up" in render(room)
    assert "transfer_inquiry" not in str(room.report)
    assert not coordinate(room.case, room.samples[1:])["authorization_checks"]


def test_earliest_discovery_survives_busy_room_and_replay(monkeypatch):
    from gabriel.identity import hermes_dispatch
    from gabriel.identity.local_investigation import coordinate, update_views
    from test_browser_timing import capture

    room = LocalRoom(uuid4())
    history = []

    def visit(tab, page, content, links=()):
        values = capture(room, "unused", 4, "Observed")
        values.update(lease=tab, content=content)
        orientation = values["orientation"]
        origin = orientation["source_url"].rsplit("/", 1)[0] + "/"
        orientation.update(
            source_url=origin + page,
            read_only_candidates=[origin + x for x in links],
            read_only_candidate_count=len(links),
        )
        orientation["supervision"] = room.plan(room.case, [], **values)
        room.record(room.case, **values)
        history.append(room.samples[-1])
        return origin

    def request(root, packet, cancelled):
        if "disposition" in packet:
            return {"approved": "scope", "denied": "escalate", "unknown": "authority"}[
                packet["disposition"]["approval"]
            ]

    monkeypatch.setattr(hermes_dispatch, "request", request)
    origin = visit("one", "alerts", "Overview", ["audit"])
    visit("one", "traffic", row("sender", "sent"))
    visit("two", "events", row("receiver", "received", 5))
    assert room.pending_routes("one") == [origin + "audit"]
    room.authorize("one", origin + "audit")
    visit("one", "audit", row("approval", "denied", 1, "0"))
    assert room.report["authorization_checks"][0]["state"] == "denied"
    for i in range(24):
        visit("one", f"detail{i}", "Overview")
    rebuilt = []
    for sample in history:
        rebuilt = update_views(rebuilt, sample)
    assert len(rebuilt) == 24
    checks = coordinate(room.case, rebuilt)["authorization_checks"]
    assert (
        checks == room.report["authorization_checks"] and checks[0]["state"] == "denied"
    )


def test_identity_worker_reassesses_authority_on_exact_receipts(tmp_path):
    from gabriel.identity.device_review import Reviews, valid
    from gabriel.identity.hermes_dispatch import publish

    room = LocalRoom(uuid4())
    worker = Reviews(tmp_path)
    sender = record(room, 1, row("sender", "sent"))
    worker.submit(room.report)
    assert "identity_access" not in worker.bindings
    receiver = record(room, 2, row("receiver", "received", 5))
    worker.submit(room.report)
    role = "identity_access"
    packet, refs, _ = worker.bindings[role]
    assert packet["checks"] == ["matched_delivery_permission_unknown"]
    assert refs == [sender, receiver]
    assert valid(packet) and not valid(dict(packet, role="threat_hunting"))
    publish(worker.pending[role][0].with_suffix(".advice"), 2)
    assert worker.snapshot()["results"][role]["evidence"] == refs
    decision = record(room, 3, row("approval", "denied", 1, "0"))
    worker.submit(room.report)
    assert role not in worker.results
    new, refs, _ = worker.bindings[role]
    assert new["checks"] == ["matched_delivery_permission_denied"]
    assert new["priority"] == "urgent_review" and new["basis"] == "prompt_review"
    assert refs == [sender, receiver, decision]
    record(room, 4, row("receiver", "received", 5, "145"))
    worker.submit(room.report)
    assert role not in worker.bindings and role not in worker.pending
    worker.cancel()


def test_approval_does_not_suppress_separate_urgent_identity_question():
    from gabriel.identity.device_review import Reviews

    room = LocalRoom(uuid4())
    record(room, 1, row("sender", "sent"))
    record(room, 2, row("receiver", "received", 5))
    record(room, 3, row("approval", "approved", 1, "0"))
    record(
        room,
        4,
        "\t\tHost\tIncident ID\tIdentity event\tAuthorized\n\tclient-88\tgrant-99\tPrivilege grant\tNo",
    )
    packet, _, _ = dict(Reviews.inputs(room.report))["identity_access"]
    assert packet["basis"] == "prompt_review"
    assert packet["priority"] == "urgent_review"
    assert "matched_delivery_permission_approved" in packet["checks"]


@pytest.mark.parametrize("reverse", [True, False])
def test_shared_captures_preserve_transfer_identity_after_new_decisions(
    monkeypatch, reverse
):
    from gabriel.identity import hermes_dispatch
    from gabriel.identity.device_review import Reviews
    from gabriel.identity.local_investigation import coordinate
    from test_browser_timing import capture

    room = LocalRoom(uuid4())
    jobs = [uuid4().hex for _ in range(3)]
    calls = []

    def request(root, packet, cancelled):
        if "disposition" in packet:
            values = packet["disposition"]
            calls.append(values)
            return {"approved": "scope", "denied": "escalate", "unknown": "authority"}[
                values["approval"]
            ]

    monkeypatch.setattr(hermes_dispatch, "request", request)

    def visit(tab, page, rows):
        values = capture(room, "unused", 4, "Observed")
        values.update(
            lease=tab,
            content=rows[0].splitlines()[0]
            + "\n"
            + "\n".join(r.splitlines()[1] for r in rows),
        )
        orientation = values["orientation"]
        orientation["source_url"] = (
            orientation["source_url"].rsplit("/", 1)[0] + "/" + page
        )
        orientation["supervision"] = room.plan(room.case, [], **values)
        room.record(room.case, **values)
        return values["evidence"]

    start = visit("one", "security", [row("sender", "sent", key=job) for job in jobs])
    end = visit(
        "two",
        "security",
        [row("receiver", "received", 5, key=job) for job in reversed(jobs)],
    )
    assert len(calls) == 1
    assert len(room.report["deliveries"]) == 3
    assert all(d["recommendation"] == "authority" for d in room.report["deliveries"])
    audit = capture(room, "x", 1, "Observed")["orientation"]["read_only_candidates"][0]
    assert room.pending_routes("one") == [audit]
    room.authorize("one", audit)
    approvals = [
        row("approval", decision, 1, "0", job)
        for job, decision in zip(jobs, ["approved", "denied"])
    ]
    approval = visit("one", "audit", approvals[::-1] if reverse else approvals)
    assert len(calls) == 3
    assert all(
        not any(job in str(surface) for job in jobs)
        for surface in (room.report, render(room), calls)
    )
    assert "Validated transfer records" in render(room)
    assert room.report["incident_brief"]["action"] == "Prompt review"
    results = room.report["authorization_checks"]
    assert [x["state"] for x in results] == ["approved", "denied", "unanswered"]
    assert coordinate(room.case, room.samples)["authorization_checks"] == results
    for i, check in enumerate(results):
        assert check["positions"][start] == [i + 1]
        assert check["positions"][end] == [3 - i]
        if i < 2:
            assert check["positions"][approval] == [2 - i if reverse else i + 1]
        else:
            assert approval not in check["positions"]
    packet, _, support = dict(Reviews.inputs(room.report))["identity_access"]
    assert packet["priority"] == "urgent_review"
    assert set(packet["checks"]) == {
        "matched_delivery_permission_" + x for x in ("approved", "denied", "unknown")
    }
    assert (
        support["matched_delivery_permission_denied"]
        != support["matched_delivery_permission_approved"]
    )
    record(room, 4, row("approval", "approved", 1, "0", jobs[1]))
    checks = room.report["authorization_checks"]
    assert [c["state"] for c in checks] == ["approved", "withheld", "unanswered"]
    assert room.report["incident_brief"]["action"] == "Reconcile sources"
    assert {d.get("recommendation") for d in room.report["deliveries"]} == {
        "scope",
        "authority",
        None,
    }


def test_scoped_corruption_preserves_unrelated_denial_but_not_ambiguous_evidence():
    room = LocalRoom(uuid4())
    record(room, 1, row("sender", "sent") + "\n" + row("sender", "sent", key="Job99"))
    record(
        room,
        2,
        row("receiver", "received", 5)
        + "\n"
        + row("receiver", "received", 5, key="Job99"),
    )
    approval = record(room, 3, row("approval", "denied", 1, "0"))
    bad = record(room, 4, row("receiver", "received", 5, "oops", "Job99"))
    denied, damaged = room.report["deliveries"]
    assert denied["authority"] == "denied" and bad not in denied["evidence"]
    assert damaged["state"] == "incomplete" and bad in damaged["evidence"]
    assert approval not in damaged["evidence"]
    assert room.report["incident_brief"]["action"] == "Prompt review"
    record(room, 5, row("receiver", "received", 5, "oops", "redacted"))
    assert {d["state"] for d in room.report["deliveries"]} == {"incomplete"}
    assert room.report["incident_brief"]["action"] != "Prompt review"


def connected_trace(
    room,
    trace,
    *,
    actor="actor-19",
    host="node-52",
    minute=3,
    result="Success",
    sender_trace=None,
):
    from test_browser_traces import span

    root = record(room, 1, span(trace, 1, 0, 1, "Authentication", "Success"))
    sibling = record(room, 2, span(trace, 2, 1, 2, "File"))
    operation = record(
        room, 3, span(trace, 3, 1, minute, "Network", result, actor, host)
    )
    sender = (
        row("sender", "sent")
        .replace("T09:", "T07:")
        .replace("AccountName\n", "AccountName\tTraceId\n")
    )
    sent = record(room, 4, sender + "\t" + (sender_trace or trace))
    receipt = record(room, 5, row("receiver", "received", 4).replace("T09:", "T07:"))
    return root, sibling, operation, sent, receipt


def test_path_to_delivery_lead_is_precise_private_and_retractable():
    from test_browser_traces import span
    from gabriel.identity.local_investigation import coordinate
    from gabriel.identity.device_review import Reviews, valid
    import json

    room = LocalRoom(uuid4())
    trace = uuid4().hex
    root, sibling, operation, sent, receipt = connected_trace(room, trace)
    (group,) = room.report["deliveries"]
    lead = group["trace_lead"]
    assert lead["steps"] == [1, 3] and lead["trace"] == 1
    assert lead["evidence"] == [root, operation, sent, receipt]
    assert sibling not in lead["evidence"]
    assert group["authority"] == "unknown"
    assert room.report["attack_status"] == "unknown"
    assert room.report["incident_brief"]["action"] == "Verify authorization"
    assert "Trace 1, path 1 → 3" in render(room)
    assert coordinate(room.case, room.samples)["deliveries"] == [group]
    assert any(
        q["owner"] == "dfir_evidence" and q["evidence"] == lead["evidence"]
        for q in room.report["event_questions"]
    )
    packet, refs, support = dict(Reviews.inputs(room.report))["dfir_evidence"]
    assert valid(packet) and "matched_trace_and_delivery" in packet["checks"]
    assert set(lead["evidence"]) <= set(refs)
    for private in [trace, "actor-19", "node-52", "job45"]:
        assert (
            private not in json.dumps(room.report).lower()
            and private not in render(room).lower()
        )
    record(room, 6, span(trace, 4, 1, 3, "Network", "Success", "actor-19", "node-52"))
    assert "trace_lead" not in room.report["deliveries"][0]
    assert "Trace 1, path" not in render(room)
    assert (
        "matched_trace_and_delivery"
        not in dict(Reviews.inputs(room.report))["dfir_evidence"][0]["checks"]
    )


@pytest.mark.parametrize(
    "change",
    [
        {"actor": "actor-28"},
        {"host": "node-55"},
        {"minute": 4},
        {"result": "Observed"},
        {"result": "Blocked"},
        {"sender_trace": "cd" * 16},
    ],
)
def test_partial_matches_cannot_extend_delivery_to_trace(change):
    room = LocalRoom(uuid4())
    connected_trace(room, uuid4().hex, **change)
    (group,) = room.report["deliveries"]
    assert group["state"] == "reported_delivery" and "trace_lead" not in group


def test_competing_sender_suppresses_association_even_without_second_receipt():
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    connected_trace(room, trace)
    assert "trace_lead" in room.report["deliveries"][0]
    other = (
        row("sender", "sent", key="batch-02")
        .replace("T09:", "T07:")
        .replace("AccountName\n", "AccountName\tTraceId\n")
    )
    record(room, 6, other + "\t" + trace)
    assert len(room.report["deliveries"]) == 2
    assert all("trace_lead" not in d for d in room.report["deliveries"])


def test_transfer_context_preserves_conflicts_without_disclosing_rows():
    from gabriel.identity.hermes_dispatch import transfer_context, validated
    groups = [
        dict(evidence=["here"], state="reported_delivery", authority=value)
        for value in ("approved", "unknown", "approved")
    ] + [
        dict(evidence=["other"], state="reported_delivery", authority="denied"),
        dict(evidence=["here"], state="disputed", authority="denied"),
    ]
    expected = ["approved", "disputed", "unknown"]
    assert transfer_context(groups, "here") == transfer_context(reversed(groups), "here") == expected
    packet = dict(options=["identity_access"], gaps=[], prior=[], last=[], conflict=True)
    assert validated(dict(packet, transfer_context=expected))["transfer_context"] == expected
    for bad in ([], "denied", ["approved", "approved"], ["unknown", "denied"], ["node-04"], [{}]):
        with pytest.raises(ValueError):
            validated(dict(packet, transfer_context=bad))
    for extra in (dict(conflict=False), dict(transfer="reported_delivery")):
        with pytest.raises(ValueError):
            validated(dict(packet, transfer_context=expected) | extra)


def test_transfer_context_drives_the_next_visit_in_both_orders(monkeypatch):
    from gabriel.identity import hermes_dispatch
    from testing.gabriel_browser.transfer_routing import trial

    keys = [uuid4().hex for _ in range(3)]
    states = dict(zip(keys, ("approved", "denied", None)))
    urls = {"https://room-3.invalid/docs/view-" + uuid4().hex[:9]: role
            for role in sorted(hermes_dispatch.ROLES)}
    packets = []

    def request(root, packet, cancelled):
        if "options" not in packet:
            return None
        packets.append(hermes_dispatch.validated(packet))
        return "alert_triage"

    monkeypatch.setattr(hermes_dispatch, "request", request)
    for order in (keys, keys[::-1]):
        result = trial(order, states, urls)
        assert result["lead"] == result["first"] == "alert_triage"
        assert packets[-1]["transfer_context"] == ["approved", "denied", "unknown"]
        assert not any(key in str(packets) for key in keys)


def test_new_audit_on_another_tab_invalidates_pending_transfer_delegation(monkeypatch):
    from gabriel.identity import hermes_dispatch
    from test_browser_timing import capture

    room = LocalRoom(uuid4())
    record(room, 1, row("sender", "sent"))
    current = capture(room, "unused", 4, "Observed")
    current.update(lease="2", content=row("receiver", "received", 5))
    origin = current["orientation"]["source_url"].rsplit("/", 1)[0]
    current["orientation"].update(read_only_candidates=[origin + "/audit"], read_only_candidate_count=1)
    seen = []

    def request(root, packet, cancelled):
        if "options" in packet:
            seen.append(packet["transfer_context"])
            record(room, 3, row("approval", "denied", 1, "0"))
            return "identity_access"

    monkeypatch.setattr(hermes_dispatch, "request", request)
    decision = room.plan(room.case, [], **current)
    assert seen == [["unknown"]]
    assert decision["lead"] is None and "pending" not in decision
    current["orientation"]["supervision"] = decision
    room.record(room.case, **current)
    assert room.report["incident_brief"]["action"] == "Prompt review"


def test_transfer_prompt_covers_every_category_and_does_not_invent_a_denial():
    from gabriel.identity.hermes_dispatch import ROLES, TRANSFER_OBSERVATIONS, transfer_prompt

    options = sorted(ROLES)
    categories = list(TRANSFER_OBSERVATIONS)
    prompt = transfer_prompt(options, categories)
    assert prompt == transfer_prompt(options, categories[::-1])
    for description in TRANSFER_OBSERVATIONS.values():
        assert description.rstrip(".") in prompt
    for role in options:
        assert role.replace("_", " ") + " handles " in prompt
    routine = transfer_prompt(options, ["unknown", "approved"])
    assert TRANSFER_OBSERVATIONS["denied"] not in routine
