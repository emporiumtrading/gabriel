"""Exercise all on-device questions in a synthetic case, then follow observed links."""
import json
import os
from pathlib import Path
from random import SystemRandom
from time import monotonic, sleep
from uuid import uuid4

from test_device_review import navigation
from gabriel.identity.device_review import ROLES, referrals
from gabriel.identity.local_investigation import LocalRoom, module_role


def run(room):
    random = SystemRandom()
    label = "unit-" + uuid4().hex[:8]
    archive = "Memory dump SHA256: " + uuid4().hex + uuid4().hex
    # Each complete view is decided before the local reviewer sees any checks.
    views = {
        "monitoring": "Telemetry missing",
        "alerts": "Critical alert open",
        "audit": "MFA disabled",
        "events": "Failed login: 9",
        "threats": "Indicator match valid until 2028-04-18T00:00:00Z",
        "cloud": "Policy drift detected",
        "exposure": "High exposure: reachable",
        "dependencies": "Response dependency check failed",
        "backups": "Restore check failed",
        "evidence": archive,
        "endpoints": archive,
        "detections": "Benign detection trial: expected miss, observed match",
        "timeline": "EventCode\ncount\n4625\n9",
    }
    refs = []

    def capture(tab, page, content, links=()):
        info = navigation(tab, page, content, links)
        refs.append(info["evidence"])
        return room.record(room.case, **info)

    lines = list(views.values())
    random.shuffle(lines)
    for i in range(3):
        capture(i, "security", "Host: " + label + "\n" + "\n".join(lines[i::3]))
    deadline = monotonic() + 125
    while True:
        feed = room.read(room.case, refs)["device_reviews"]
        if not feed["pending"]:
            break
        assert monotonic() < deadline
        sleep(0.2)
    assert set(feed["results"]) == ROLES and all(
        x["state"] == "ready" for x in feed["results"].values()
    ), feed
    initial = room.reviews.bindings.copy()
    targets = list(referrals(feed["results"]))
    requested = {q["recipient"] for q in targets}
    # Offer every module in arbitrary order with an unsafe distractor.
    paths = list(views)
    random.shuffle(paths)
    links = capture(4, "dashboard", "Overview", ["delete", *paths])
    assert set(links) == {"https://desk.invalid/" + p for p in paths + ["dashboard"]}
    assert module_role(links[1]) in requested
    current = room.read(room.case, refs)["device_reviews"]
    # A new capture is itself a custody artifact, even on an empty dashboard.
    # Only advice for unchanged inputs may carry over from the first round.
    unchanged = {r for r in ROLES if room.reviews.bindings[r] == initial[r]}
    assert unchanged and "dfir_evidence" not in unchanged
    assert all(current["results"][r] == feed["results"][r] for r in unchanged)
    assert len(current["results"]) + current["pending"] == 13
    assert all(
        refs[-1] in row["evidence"]
        for r, row in current["results"].items()
        if r not in unchanged
    )
    assert {q["sender"] for q in current["followups"]} == {
        q["sender"]
        for q in targets
        if q["recipient"] == module_role(links[1]) and q["sender"] in unchanged
    }
    # The console exposes the remaining modules on every visit. Use the
    # room's order, never the label of an expected lead, to pick the next view.
    visited = []
    views["incidents"] = (
        "\t\tComputer\tTimeGenerated\tAccountName\tEvent Type\tResult\n\t"
        + label
        + "\t2026-01-01T05:42:01Z\tStaff-43\tLogon\tSucceeded"
    )
    while len(links) > 1:
        room.authorize(4, links[1])
        page = links[1].split("/")[-1]
        assert page not in visited and page in views
        visited.append(page)
        if page == "timeline":
            paths.append("incidents")
        paths.remove(page)
        random.shuffle(paths)
        links = capture(
            4, page, "Host: " + label + "\n" + views[page], ["delete", *paths]
        )
        assert set(links) == {"https://desk.invalid/" + p for p in paths + [page]}
        report = room.read(room.case, refs)
        assert report["attack_status"] == "unknown"
        for q in report["device_reviews"]["followups"]:
            if q.get("returned") == refs[-1]:
                assert q["recipient"] == module_role("https://desk.invalid/" + page)
                assert bool(q["checks"]) == (page != "timeline"), (page, q)
                assert set(q["evidence"]) <= set(refs[:-1])
    assert set(visited) == set(views)
    completed = report["device_reviews"]["followups"]
    assert completed and all("returned" in q for q in completed)
    assert any(q["checks"] for q in completed)
    print(
        json.dumps(
            dict(
                answers=len(targets),
                domains=len(requested),
                cross_role=sum(q["sender"] != q["recipient"] for q in targets),
                visits=visited,
                returned=len(completed),
                cited=sum(bool(q["checks"]) for q in completed),
                senders=sorted(set(q["sender"] for q in completed)),
            )
        )
    )


if __name__ == "__main__":
    root = Path(os.environ["GABRIEL_DEVICE_QUEUE"])
    room = LocalRoom(uuid4())
    try:
        run(room)
    finally:
        room.close()
    assert not list(root.glob("*.specialist"))
