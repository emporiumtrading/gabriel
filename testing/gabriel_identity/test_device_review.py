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
