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
