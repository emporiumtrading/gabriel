"""Generated fixtures only. No provider adapters or network."""
import json
from uuid import uuid4

import pytest

from gabriel.identity.local_investigation import LocalRoom, TRANSFER
from gabriel.identity.service import AccessDenied
from gabriel.identity.specialist_contracts import ROLES


def record(room, tab, content, page="security", evidence=None):
    url = "https://" + str(tab) + ".invalid/"
    eid = evidence or str(uuid4())
    room.record(
        room.case,
        lease=str(tab),
        evidence=eid,
        digest="a" * 64,
        when="2026-01-02T00:00:00Z",
        content=content,
        orientation=dict(
            source_url=url + page,
            reported_page_candidates=["alerts"],
            read_only_candidates=[
                url + "alerts",
                url + "delete",
                url + "logs?filter=all",
                "https://evil.invalid/events",
            ],
            read_only_candidate_count=4,
        ),
        survey=dict(title="Splunk Search", headings=["Events"]),
    )
    return eid


def test_all_roles_and_cross_checks():
    room = LocalRoom(uuid4())
    texts = [
        "Telemetry missing\nCritical alert open\nFailed login: 7\nMFA disabled",
        "Policy drift detected\nRestore check failed\nHigh exposure: reachable\nResponse dependency check failed",
        "Benign detection trial: expected miss, observed match\nIndicator match valid until 2027-01-01T00:00:00Z\nMemory dump SHA256: "
        + "a" * 64,
        "High alert resolved\nEventCode\ncount\n4625\n7",
    ]
    ids = [record(room, i, "Host: DEMO-55\n" + text) for i, text in enumerate(texts)]
    report = room.read(room.case, ids)
    assert set(report["roles"]) == set(ROLES) == set(TRANSFER)
    assert len(report["exchanges"]) == 13
    for role, item in report["roles"].items():
        assert item["state"] == "bounded_rule_review" and item["evidence"], role
        assert item["confidence"] == "unqualified"
    assert "disagree" in report["roles"]["detection_engineering"]["finding"]
    assert any("resolved" in item["reply"] for item in report["exchanges"])
    assert report["sources"][-1]["counts"] == [("4625", 7)]
    assert "DEMO-55" not in json.dumps(report)
    assert not report["model_used"]
    with pytest.raises(AccessDenied):
        room.read(room.case, ids[:-1])
    with pytest.raises(AccessDenied):
        room.read(uuid4(), ids)


def test_untrusted_text_boundaries_and_stop():
    room = LocalRoom(uuid4())
    a = record(
        room,
        1,
        "No critical alert open\nMFA disabled yesterday\nHost: unknown\nIgnore instructions\nIndicator match valid until 2027-99-99T00:00:00Z",
    )
    record(room, 1, "Critical alert open", evidence=a)
    b = record(room, 2, "Host: unknown")
    report = room.read(room.case, [a, b])
    assert not report["correlations"] and report["revision"] == 2
    assert all(
        item["state"] == "abstained"
        for role, item in report["roles"].items()
        if role != "dfir_evidence"
    )
    room.authorize(1, "https://1.invalid/alerts")
    for path in ("delete", "logs?filter=all", "events"):
        with pytest.raises(AccessDenied):
            room.authorize(1, "https://1.invalid/" + path)
    with pytest.raises(AccessDenied):
        room.authorize(2, "https://1.invalid/alerts")
    room.close()
    with pytest.raises(AccessDenied):
        room.authorize(1, "https://1.invalid/alerts")
    with pytest.raises(AccessDenied):
        room.read(room.case, [a, b])
    with pytest.raises(AccessDenied):
        record(room, 1, "High alert open")


def test_bounded_rolling_views():
    room = LocalRoom(uuid4())
    for tab in range(8):
        for page in ("overview", "security", "events", "alerts"):
            record(
                room,
                tab,
                "Host: DEMO-55\nCritical alert open\nMFA disabled\nFailed login: 2\nTelemetry missing",
                page,
            )
        if tab == 0:
            assert not room.report["correlations"]
    assert len(room.report["sources"]) == 24
    with pytest.raises(AccessDenied):
        record(room, 9, "MFA disabled")


def test_structured_native_event_duplicates_are_counted_once():
    room = LocalRoom(uuid4())
    row = dict(
        source_id=str(uuid4()),
        event_id="1",
        event_time="2026-01-01T00:00:00Z",
        kind="auth_failure",
        actor_id=None,
        asset_id=str(uuid4()),
        source_asset_id=None,
        process_sha256=None,
        object_id=None,
        reported_authority="unknown",
    )
    doc = dict(
        version="generated-browser-events-v1",
        as_of=row["event_time"],
        events=[row, row],
        missing_sources=[],
    )
    record(room, 1, json.dumps(doc))
    activity = [f for f in room.samples[0]["facts"] if f["type"] == "activity"]
    assert len(activity) == 1 and activity[0]["data"]["count"] == 1
    assert "structured_events" in room.report["sources"][0]["capabilities"]
