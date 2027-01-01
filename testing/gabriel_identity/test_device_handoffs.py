"""Exercise delegation, return, reassignment and withdrawal in a real local room."""
import json
from types import SimpleNamespace

import pytest
from gabriel.identity.device_handoffs import TEAM, valid_handoff
from gabriel.identity.device_review import publish, read
from test_device_review import make_return, navigation
from tooling.scripts import gabriel_device_review as server


def start(monkeypatch, tmp_path):
    room, path, refs = make_return(monkeypatch, tmp_path)
    publish(path.with_suffix(".advice"), 1)
    room.record(room.case, **navigation(2, "alerts", links=["audit"]))
    approval = navigation(2, "audit", "MFA disabled")
    room.record(room.case, **approval)
    (job,) = tmp_path.glob("*.handoff")
    packet = read(job)
    assert valid_handoff(packet)
    assert packet["reviewer"] == "identity_access"
    assert packet["current"] == ["identity authorized unknown"]
    assert not any(ref in json.dumps(packet) for ref in refs + [approval["evidence"]])
    return room, job, refs + [approval["evidence"]]


def advice(room):
    return room.read(room.case, [s["evidence"] for s in room.samples])["device_reviews"]


def test_reassign_new_facts_and_retract_descendants(monkeypatch, tmp_path):
    room, job, refs = start(monkeypatch, tmp_path)
    publish(job.with_suffix(".advice"), TEAM.index("incident_scoping"))
    (q,) = advice(room)["handoffs"]
    assert q["evidence"] == refs and q["sender"] == "identity_access"
    links = room.record(
        room.case,
        **navigation(3, "dashboard", links=["exposure", "delete", "timeline"])
    )
    assert links[1].endswith("/timeline")
    room.authorize(3, links[1])
    result = navigation(
        3,
        "timeline",
        "\t\tComputer\tTimeGenerated\tAccountName\tEvent Type\tResult\n\tdesk-01\t2026-01-01T05:42:01Z\tStaff-43\tProcess\tObserved",
    )
    room.record(room.case, **result)
    (job,) = tmp_path.glob("*.handoff")
    assert read(job)["current"] == ["activity category process"]
    publish(job.with_suffix(".advice"), TEAM.index("threat_hunting"))
    first, second = advice(room)["handoffs"]
    assert first == q and second["sender"] == "incident_scoping"
    assert second["evidence"] == refs + [result["evidence"]]
    room.record(room.case, **navigation(2, "monitoring", "Overview"))
    assert not advice(room)["handoffs"] and not room.handoffs.results
    room.close()
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize(
    "value", [True, -1, 13, None, "2", TEAM.index("recovery_learning")]
)
def test_invalid_result_has_no_authority(monkeypatch, tmp_path, value):
    room, job, _ = start(monkeypatch, tmp_path)
    publish(job.with_suffix(".advice"), value)
    result = advice(room)
    assert not result["handoffs"] and result["handoff_unavailable"] == 1
    room.close()


def test_repeated_evidence_cannot_extend_a_thread(monkeypatch, tmp_path):
    room, job, _ = start(monkeypatch, tmp_path)
    publish(job.with_suffix(".advice"), TEAM.index("identity_access"))
    room.record(room.case, **navigation(3, "dashboard", links=["audit"]))
    room.record(room.case, **navigation(3, "audit", "MFA disabled"))
    assert any(q.get("handoff") and q["checks"] for q in advice(room)["followups"])
    assert not list(tmp_path.glob("*.handoff"))
    room.close()


def test_new_return_required(monkeypatch, tmp_path):
    room, job, _ = start(monkeypatch, tmp_path)
    packet = read(job)
    for fields in (
        dict(extra="untrusted"),
        dict(current=["raw label"]),
        dict(current=packet["previous"]),
    ):
        assert not valid_handoff(dict(packet, **fields))
    monkeypatch.setattr(
        server.subprocess, "run", lambda *a, **kw: SimpleNamespace(stdout="12 0")
    )
    with pytest.raises(ValueError):
        server.handoff("local", packet)
    room.close()
    assert not list(tmp_path.iterdir())


def test_cited_chain_survives_redundant_views_but_not_replacement(monkeypatch, tmp_path):
    room, job, refs = start(monkeypatch, tmp_path)
    publish(job.with_suffix(".advice"), TEAM.index("identity_access"))
    assert advice(room)["handoffs"]
    for n in range(30):
        room.record(room.case, **navigation(2, f"archive/{n}", "MFA disabled"))
    assert len(room.samples) == 24
    assert advice(room)["handoffs"][0]["evidence"] == refs
    room.record(room.case, **navigation(2, "audit", "Overview"))
    assert not advice(room)["handoffs"]
    assert not room.handoffs.support
    room.close()


def test_identical_requests_keep_distinct_citations_and_replace_stale_owner(tmp_path):
    from gabriel.identity.device_handoffs import Handoffs

    queue = Handoffs(tmp_path)

    def view(ref, state):
        return dict(evidence=ref, facts=[dict(type="coverage", data=dict(state=state))])

    samples = [
        view("left", "missing"),
        view("right", "missing"),
        view("result", "available"),
    ]
    parents = [
        dict(
            sender="telemetry_health",
            recipient="telemetry_health",
            evidence=[ref],
            challenge=True,
        )
        for ref in ("left", "right")
    ]
    returns = [
        dict(parent, returned="result", checks=["assess_visibility_gaps"])
        for parent in parents
    ]
    queue.submit(returns, samples)
    (job,) = tmp_path.glob("*.handoff")
    queue.submit(returns[::-1], samples)
    assert list(tmp_path.glob("*.handoff")) == [job]
    publish(job.with_suffix(".advice"), TEAM.index("telemetry_health"))
    assert [q["evidence"] for q in queue.snapshot(returns, parents)] == [
        ["left", "result"],
        ["right", "result"],
    ]
    queue.submit(returns[1:], samples[1:])
    assert not queue.snapshot(returns[1:], parents[1:])
    (replacement,) = tmp_path.glob("*.handoff")
    assert replacement != job
    queue.cancel()
    assert not list(tmp_path.iterdir())
