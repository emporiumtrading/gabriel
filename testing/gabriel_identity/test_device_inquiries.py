"""Synthetic disagreements, scoped delegation and withdrawal."""
from uuid import uuid4

import pytest
from gabriel.identity import device_inquiries as inquiries
from gabriel.identity.local_investigation import LocalRoom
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
            )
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
            )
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
            **navigation(tab, "overview", row(category, 2 + tab * 5), ["timeline"])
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
