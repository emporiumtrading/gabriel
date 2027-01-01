"""Synthetic disagreements, scoped delegation and withdrawal."""
from uuid import uuid4

import pytest
from gabriel.identity import device_inquiries as inquiries
from gabriel.identity.local_investigation import LocalRoom, order_views
from test_browser_comparisons import coverage, approval, artifact
from test_device_review import navigation

ANSWER = dict(
    recipient="telemetry_health",
    routine="Delayed collection during maintenance",
    concern="Loss of sensor reporting",
    question="Which collection windows overlap?",
)


def start(tmp_path, monkeypatch):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    for tab, state in enumerate(("Missing", "Available")):
        room.record(
            room.case,
            **navigation(
                tab, "overview", coverage("Private", state), ["health", "delete"]
            ),
        )
    (job,) = tmp_path.glob("*.inquiry")
    assert inquiries.read(job) == dict(
        observations=["Sensor delivery available", "Sensor delivery missing"]
    )
    return room, job


def test_route_and_withdraw(tmp_path, monkeypatch):
    room, job = start(tmp_path, monkeypatch)
    inquiries.publish(job.with_suffix(".advice"), ANSWER)
    assert room.pending_routes(0) == ["https://desk.invalid/health"]
    room.authorize(0, "https://desk.invalid/health")
    data = navigation(0, "health", coverage("Unrelated", "Stale"))
    room.record(room.case, **data)
    (q,) = room.followups.values()
    assert q["inquiry"] and q["returned"] == data["evidence"] and q["checks"]
    assert room.pending_routes(1) == ["https://desk.invalid/health"]
    assert not list(tmp_path.glob("*.challenge"))
    room.record(room.case, **navigation(1, "overview", coverage("Private", "Missing")))
    assert not room.followups and not room.inquiries.snapshot(room.report)
    room.close()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "changes",
    [
        dict(recipient=["alert_triage"]),
        dict(recipient="invalid"),
        dict(recipient="alert_triage"),
        dict(question="Go to https://bad.invalid?"),
        dict(question="Download another record?"),
        dict(concern=ANSWER["routine"]),
        dict(action="anything"),
        dict(routine=None),
    ],
)
def test_fail_closed(changes, tmp_path, monkeypatch):
    room, job = start(tmp_path, monkeypatch)
    inquiries.publish(job.with_suffix(".advice"), {**ANSWER, **changes})
    assert not room.pending_routes(0)
    assert list(room.inquiries.results.values()) == [None]
    room.close()


def test_cancel_pending(tmp_path, monkeypatch):
    room, job = start(tmp_path, monkeypatch)
    room.close()
    assert not job.exists()


def test_vocabulary():
    for other in [
        "Sensor delivery missing",
        "Session event network observed",
        "Private host",
        None,
    ]:
        assert not inquiries.valid_packet(
            dict(observations=["Sensor delivery missing", other])
        )
    assert not inquiries.valid_packet(
        dict(
            observations=["Sensor delivery missing", "Sensor delivery stale"],
            host="hidden",
        )
    )


def test_two_scopes(tmp_path, monkeypatch):
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    digest = uuid4().hex + uuid4().hex
    for tab, (status, custody) in enumerate([("No", "Gap"), ("Yes", "Complete")]):
        room.record(
            room.case,
            **navigation(
                tab, "overview", approval(status) + "\n" + artifact(digest, custody)
            ),
        )
    assert sorted(
        inquiries.read(p)["observations"] for p in tmp_path.glob("*.inquiry")
    ) == [
        ["Approval for privilege grant no", "Approval for privilege grant yes"],
        [
            "Artifact integrity match custody complete",
            "Artifact integrity match custody gap",
        ],
    ]
    room.close()


@pytest.mark.parametrize(
    "source,state,expected",
    [
        ("Private", "Stale", "additional"),
        ("Private", "Available", "repeated"),
        ("Private", "Missing", "repeated"),
        ("Different", "Stale", "unlinked"),
    ],
)
def test_evaluate_third_observation(tmp_path, monkeypatch, source, state, expected):
    from gabriel.identity.device_handoffs import TEAM

    room, job = start(tmp_path, monkeypatch)
    inquiries.publish(job.with_suffix(".advice"), ANSWER)
    (url,) = room.pending_routes(0)
    room.authorize(0, url)
    third = navigation(0, "health", coverage(source, state))
    room.record(room.case, **third)
    (q,) = room.followups.values()
    assert q["return_review"]["state"] == expected
    assert q["returned"] == third["evidence"]
    assert not list(tmp_path.glob("*.inquiry"))
    if expected == "additional":
        (onward,) = tmp_path.glob("*.handoff")
        assert inquiries.read(onward) == dict(
            reviewer="telemetry_health",
            previous=["coverage state available", "coverage state missing"],
            current=["coverage state stale"],
        )
        inquiries.publish(onward.with_suffix(".advice"), TEAM.index("telemetry_health"))

        def advice():
            return room.read(room.case, [s["evidence"] for s in room.samples])[
                "device_reviews"
            ]

        (child,) = advice()["handoffs"]
        assert child["evidence"] == [*q["evidence"], q["returned"]]
        room.record(
            room.case, **navigation(0, "health", coverage("Different", "Stale"))
        )
        assert not advice()["handoffs"] and not room.handoffs.results
    else:
        assert not list(tmp_path.glob("*.handoff"))
    room.close()


@pytest.mark.parametrize(
    "account,expected", [("staff-08", "additional"), ("staff-19", "conflict")]
)
def test_session_return_bound_to_trace(tmp_path, monkeypatch, account, expected):
    from test_browser_sequences import row

    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    for tab, category in enumerate(("Authentication", "File")):
        room.record(
            room.case,
            **navigation(tab, "overview", row(category, 2 + tab * 5), ["timeline"]),
        )
    (job,) = tmp_path.glob("*.inquiry")
    inquiries.publish(
        job.with_suffix(".advice"),
        dict(
            ANSWER,
            recipient="incident_scoping",
            question="Do the session events overlap?",
        ),
    )
    (url,) = room.pending_routes(0)
    room.authorize(0, url)
    third = navigation(
        0,
        "timeline",
        row("Process", 4, account=account) + "\n" + row("Network", 5, trace="ae" * 16),
    )
    room.record(room.case, **third)
    (q,) = room.followups.values()
    assert q["return_review"] == dict(
        state=expected, observation="Session event process observed"
    )
    if expected == "additional":
        (job,) = tmp_path.glob("*.handoff")
        assert inquiries.read(job)["current"] == ["activity category process"]
    else:
        assert not list(tmp_path.glob("*.handoff"))
    room.close()


def test_supervisor_sees_scoped_outcome_not_free_text(monkeypatch, tmp_path):
    from gabriel.identity import hermes_dispatch

    room, job = start(tmp_path, monkeypatch)
    inquiries.publish(job.with_suffix(".advice"), ANSWER)
    (url,) = room.pending_routes(0)
    room.authorize(0, url)
    data = navigation(0, "health", coverage("Private", "Stale"))
    packets = []

    def choose(root, packet, cancelled):
        packets.append(hermes_dispatch.validated(packet))
        return packet["options"][0]

    monkeypatch.setattr(hermes_dispatch, "request", choose)
    room.plan(room.case, [], **data)
    assert packets[0]["returns"] == ["telemetry_health additional"]
    assert not any(
        x in str(packets) for x in [data["evidence"], "Private", ANSWER["question"]]
    )
    for invalid in (
        ["unknown additional"],
        ["telemetry_health additional"] * 2,
        ["telemetry_health " + data["evidence"]],
        None,
        [{}],
    ):
        with pytest.raises(ValueError):
            hermes_dispatch.validated(dict(packets[0], returns=invalid))
    room.close()


def test_pending_prefers_current_tab_lead_only_with_supported_question(
    monkeypatch, tmp_path
):
    room, job = start(tmp_path, monkeypatch)
    inquiries.publish(job.with_suffix(".advice"), ANSWER)
    for i, state in enumerate(("Yes", "No")):
        data = navigation(
            i + 3, "overview", approval(state), ["health", "audit", "logs"]
        )
        data["orientation"]["supervision"] = dict(
            lead="telemetry_health" if i == 0 else "threat_hunting"
        )
        room.record(room.case, **data)
    (job,) = tmp_path.glob("*.inquiry")
    inquiries.publish(
        job.with_suffix(".advice"), dict(ANSWER, recipient="identity_access")
    )
    assert [url.split("/")[-1] for url in room.pending_routes(3)] == ["health", "audit"]
    assert set(url.split("/")[-1] for url in room.pending_routes(4)) == {
        "health",
        "audit",
    }
    room.close()


def test_path_inquiry_revision_and_ambiguity(tmp_path, monkeypatch):
    from test_browser_delivery import connected_trace, row
    from test_browser_traces import span
    from test_local_investigation import record

    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    root, sibling, operation, sent, receipt = connected_trace(room, trace)

    def answer(state, comparison):
        (job,) = [
            p
            for p in tmp_path.glob("*.inquiry")
            if inquiries.read(p)["observations"][0] == inquiries.PATH_MATCH
        ]
        assert inquiries.read(job) == dict(
            observations=[inquiries.PATH_MATCH, inquiries.PATH_PERMISSIONS[state]]
        )
        inquiries.publish(
            job.with_suffix(".advice"), dict(permission=state, comparison=comparison)
        )
        return [
            q
            for q in room.inquiries.snapshot(room.report)
            if "observation_evidence" in q
        ]

    (first,) = answer("unknown", "authorizationRequest")
    assert first["recipient"] == "identity_access"
    assert first["observation_evidence"] == [
        [root, operation, sent, receipt],
        [sent, receipt],
    ]
    assert sibling not in first["evidence"]
    approval = record(
        room, 6, row("approval", "denied", 1, "0").replace("T09:", "T07:")
    )
    assert first not in room.inquiries.snapshot(room.report)
    (second,) = answer("denied", "networkOperation")
    assert second["recipient"] == "incident_scoping"
    assert second["observation_evidence"][1] == [sent, receipt, approval]
    assert approval not in second["observation_evidence"][0]
    assert room.report["incident_brief"]["action"] == "Prompt review"
    record(room, 7, span(trace, 4, 1, 3, "Network", "Success", "actor-19", "node-52"))
    assert not any(
        "observation_evidence" in q for q in room.inquiries.snapshot(room.report)
    )
    assert room.report["incident_brief"]["action"] == "Prompt review"
    room.close()


def test_path_vocabulary_is_directional():
    for state in inquiries.PATH_PERMISSIONS.values():
        assert inquiries.valid_packet(dict(observations=[inquiries.PATH_MATCH, state]))
        assert not inquiries.valid_packet(
            dict(observations=[state, inquiries.PATH_MATCH])
        )
        assert not inquiries.valid_packet(
            dict(observations=[inquiries.PATH_MATCH, state + " extra"])
        )


@pytest.mark.parametrize("check", list(inquiries.PATH_FIELDS))
def test_path_answer_checks_field_and_reported_permission(check):
    for state, description in inquiries.PATH_PERMISSIONS.items():
        pair = [inquiries.PATH_MATCH, description]
        decision = dict(permission=state, comparison=check)
        answer = inquiries.path_answer(pair, decision)
        assert inquiries.valid_answer(answer)
        role, record, field = inquiries.PATH_FIELDS[check]
        assert (
            answer["recipient"] == role
            and field in answer["question"]
            and record in answer["question"]
        )
        for exp in (
            None,
            dict(decision, recipient=role),
            dict(decision, comparison=["bad"]),
            dict(decision, comparison="send"),
            dict(decision, permission="unknown" if state != "unknown" else "approved"),
        ):
            assert inquiries.path_answer(pair, exp) is None


@pytest.mark.parametrize(
    "choice,destination",
    [
        ("receiptObject", "evidence"),
        ("networkOperation", "timeline"),
        ("authorizationDestination", "audit"),
    ],
)
def test_path_question_drives_only_matching_approved_route(
    tmp_path, monkeypatch, choice, destination
):
    from test_browser_delivery import connected_trace
    from test_browser_traces import span
    from test_local_investigation import record

    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    connected_trace(room, trace)
    room.record(
        room.case,
        **navigation(8, "overview", links=["evidence", "timeline", "audit", "delete"]),
    )
    (job,) = [
        p
        for p in tmp_path.glob("*.inquiry")
        if inquiries.read(p)["observations"][0] == inquiries.PATH_MATCH
    ]
    assert not room.pending_routes(8)
    inquiries.publish(
        job.with_suffix(".advice"), dict(permission="unknown", comparison=choice)
    )
    selected = "https://desk.invalid/" + destination
    assert room.pending_routes(8) == [selected]
    extra = navigation(11, "overview", links=["alerts", destination])["orientation"]
    extra["supervision"] = {"lead": "alert_triage"}
    questions = room.inquiries.snapshot(room.report)
    assert order_views(extra, room.report, "11", questions=questions)[1] == selected
    room.authorize(8, selected)
    unrelated = navigation(8, destination, "Unrelated report")
    from gabriel.identity import hermes_dispatch, browser_review
    from gabriel.identity.local_investigation import coordinate
    from test_investigation_report import render

    monkeypatch.setattr(hermes_dispatch, "request", lambda *args: None)
    plan = room.plan(room.case, [], **unrelated)
    assert list(plan["path_choices"].values()) == [choice]
    unrelated["orientation"]["supervision"] = plan
    room.record(room.case, **unrelated)
    rebuilt = coordinate(room.case, room.samples)
    question = rebuilt["deliveries"][0]["open_comparison"]
    assert question["owner"] == inquiries.PATH_FIELDS[choice][0]
    assert question["owner"] in browser_review.pending_roles(rebuilt)
    assert question["question"] in render(room)
    assert browser_review.pending_checks(rebuilt) == [choice]
    assert not browser_review.pending_checks(rebuilt, {question["owner"]})
    assert "path_choices" not in str(rebuilt["sources"])
    damaged = dict(
        room.samples[-1],
        routing=dict(supervision=dict(plan, path_choices={"unknown": choice})),
    )
    assert (
        "open_comparison"
        not in coordinate(room.case, [*room.samples[:-1], damaged])["deliveries"][0]
    )
    (followup,) = room.followups.values()
    assert followup["returned"] == unrelated["evidence"]
    assert followup["return_review"] == dict(state="unlinked")
    assert room.report["attack_status"] == "unknown"
    record(room, 7, span(trace, 4, 1, 3, "Network", "Success", "actor-19", "node-52"))
    assert not room.followups and not room.pending_routes(8)
    assert not any("open_comparison" in d for d in room.report["deliveries"])
    room.close()


def verification_row(
    trace, source="receipt", field="Object ID", value="item-112", minute=4
):
    return (
        f"\t\tVerification source\tOrigin host\tTransfer ID\tTraceId\tAccount\tTimestamp\t{field}"
        f"\n\t{source}\tnode-52\tJob45\t{trace}\tactor-19\t2026-01-01T07:{minute:02d}:00Z\t{value}"
    )


@pytest.mark.parametrize(
    "source,field,value,minute,comparison,route",
    [
        ("receipt", "Object ID", "item-112", 4, "receiptObject", "evidence"),
        ("receipt", "Destination ID", "store-45", 4, "receiptDestination", "evidence"),
        ("network", "Operation ID", "op-15", 3, "networkOperation", "timeline"),
        ("network", "Destination ID", "store-45", 3, "networkDestination", "timeline"),
        (
            "authorization",
            "Request ID",
            "change-21",
            1,
            "authorizationRequest",
            "audit",
        ),
        (
            "authorization",
            "Destination ID",
            "store-45",
            1,
            "authorizationDestination",
            "audit",
        ),
    ],
)
def test_actual_field_return_and_late_conflict(
    tmp_path, monkeypatch, source, field, value, minute, comparison, route
):
    import json
    from test_browser_delivery import connected_trace, row
    from test_local_investigation import record
    from test_investigation_report import render
    from gabriel.identity.local_investigation import coordinate
    from gabriel.identity.hermes_dispatch import feedback

    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room = LocalRoom(uuid4())
    trace = uuid4().hex
    connected_trace(room, trace)
    sender = (
        row("sender", "sent")
        .replace("T09:", "T07:")
        .replace("AccountName\n", "AccountName\tTraceId\tOperation ID\tRequest ID\n")
    )
    sent = record(room, 4, sender + "\t" + trace + "\top-15\tchange-21")
    for tab in [8, 9]:
        room.record(room.case, **navigation(tab, "overview", links=[route]))
    (job,) = [
        p
        for p in tmp_path.glob("*.inquiry")
        if inquiries.read(p)["observations"][0] == inquiries.PATH_MATCH
    ]
    inquiries.publish(
        job.with_suffix(".advice"), dict(permission="unknown", comparison=comparison)
    )
    url = "https://desk.invalid/" + route
    assert room.pending_routes(8) == [url]
    room.authorize(8, url)
    result = navigation(8, route, verification_row(trace, source, field, value, minute))
    room.record(room.case, **result)
    (followup,) = room.followups.values()
    (check,) = room.report["deliveries"][0]["field_checks"]
    assert check["comparison"] == comparison and check["state"] == "field_match"
    assert followup["return_review"]["state"] == "field_match"
    assert feedback([followup]) == [check["owner"] + " field_match"]
    assert check["evidence"] == [sent, result["evidence"]]
    assert not room.pending_routes(9)
    assert "reported value matches" in render(room)
    assert room.report["deliveries"][0]["authority"] == "unknown"
    assert (
        coordinate(room.case, room.samples)["deliveries"] == room.report["deliveries"]
    )
    for secret in [trace, value, "Job45", "actor-19", "node-52"]:
        assert secret not in render(room) and secret not in json.dumps(room.report)
    record(room, 10, verification_row(trace, source, field, "other-99", minute))
    assert room.report["deliveries"][0]["field_checks"][0]["state"] == "conflict"
    assert "reported value matches" not in render(room)
    assert room.report["incident_brief"]["action"] == "Reconcile sources"
    assert room.pending_routes(9) == [url]
    assert room.report["attack_status"] == "unknown"
    room.close()


@pytest.mark.parametrize(
    "original,replacement",
    [
        ("Job45", "job45"),
        ("actor-19", "actor-91"),
        ("node-52", "node-42"),
        ("07:04", "07:02"),
        ("07:04", "07:31"),
        ("Object ID", "Request ID"),
        ("item-112", "unknown"),
        ("receipt", "unverified"),
    ],
)
def test_no_misbound_secondary_claim(original, replacement):
    from test_browser_delivery import connected_trace
    from test_local_investigation import record

    room = LocalRoom(uuid4())
    trace = uuid4().hex
    connected_trace(room, trace)
    record(room, 6, verification_row(trace).replace(original, replacement))
    assert "field_checks" not in room.report["deliveries"][0]


def test_malformed_return_withdraws_match_until_replaced():
    from test_browser_delivery import connected_trace
    from test_local_investigation import record

    room = LocalRoom(uuid4())
    trace = uuid4().hex
    connected_trace(room, trace)
    record(room, 6, verification_row(trace))

    def check():
        return room.report["deliveries"][0]["field_checks"][0]

    assert check()["state"] == "field_match"
    missing = record(room, 7, verification_row(trace) + "\n\treceipt\ttruncated")
    assert check()["state"] == "ambiguous"
    assert missing in check()["evidence"]
    record(room, 7, verification_row(trace, value="different-77"))
    assert check()["state"] == "conflict"
    assert missing not in check()["evidence"]
    room.close()
