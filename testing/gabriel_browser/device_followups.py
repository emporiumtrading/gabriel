"""Exercise all on-device questions in a synthetic case, then follow observed links."""
import json
import os
import sys
from pathlib import Path
from random import SystemRandom
from time import monotonic, sleep
from uuid import uuid4

from test_device_review import navigation
from gabriel.identity.device_review import ROLES, referrals
from gabriel.identity.local_investigation import LocalRoom, module_role


def run(room, *, interleaved=False):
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
    independent = {
        "monitoring": "\t\tHost\tLog source\tCoverage\n\t" + label + "\tOffice\tStale",
        "audit": "\t\tHost\tIdentity event\tAuthorized\n\t"
        + label
        + "\tPrivilege grant\tYes",
        "timeline": "\t\tComputer\tTimeGenerated\tAccountName\tEvent Type\tResult\n\t"
        + label
        + "\t2026-01-01T05:51:11Z\tStaff-43\tFile\tObserved",
        "evidence": "Host: "
        + label
        + "\nMemory dump SHA256: "
        + uuid4().hex
        + uuid4().hex,
        "backups": "Restore check failed",
    }
    refs = []

    def capture(tab, page, content, links=()):
        info = navigation(tab, page, content, links)
        if tab == 5:
            orientation = info["orientation"]
            orientation["source_url"] = "https://records.invalid/" + page
            orientation["read_only_candidates"] = [
                "https://records.invalid/" + p for p in links
            ]
        refs.append(info["evidence"])
        return room.record(room.case, **info)

    lines = list(views.values())
    random.shuffle(lines)
    extra = [""] * 3
    if interleaved:
        first, second = uuid4().hex, uuid4().hex
        t = random.randrange(0, 40)

        def event(trace, minute, kind, outcome="Observed"):
            return (
                "\n\t\tHost\tTrace ID\tTimestamp\tCategory\tOutcome"
                f"\n\t{label}\t{trace}\t2026-01-01T04:{minute:02}:00Z\t{kind}\t{outcome}"
            )

        extra[0] = event(first, t + 7, "Network") + event(second, t + 2, "Process")
        extra[1] = (
            event(second, t + 6, "Network")
            + event(first, t, "Authentication")
            + event(first, t + 5, "File")
        )
        extra[2] = event(first, t + 3, "Process") + event(
            second, t + 4, "File", "Blocked"
        )
        independent["audit"] += event(first, t + 7, "Network", "Blocked")
    for i in range(3):
        capture(
            i, "security", "Host: " + label + "\n" + "\n".join(lines[i::3]) + extra[i]
        )
    if interleaved:
        brief = room.read(room.case, refs)["incident_brief"]
        assert brief["action"] == "Investigate sequence"
        ordered, survivor = brief["sequences"]
        assert [s["category"] for s in ordered["steps"]] == [
            "authentication",
            "process",
            "file",
            "network",
        ]
        assert [s["evidence"] for s in ordered["steps"]] == [
            [refs[i]] for i in (1, 2, 1, 0)
        ]
        assert [s["outcome"] for s in survivor["steps"]] == [
            "observed",
            "blocked",
            "observed",
        ]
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
    # Additional supporting views must not be retroactively cited by an earlier question.
    unchanged = {r for r in ROLES if room.reviews.bindings[r] == initial[r]}
    assert unchanged and "dfir_evidence" not in unchanged
    assert current["results"] == feed["results"] and not current["pending"]
    assert all(refs[-1] not in row["evidence"] for row in current["results"].values())
    assert {q["sender"] for q in current["followups"]} == {
        q["sender"] for q in targets if q["recipient"] == module_role(links[1])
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
        if page == "timeline":
            counts_only = refs[-1]
        report = room.read(room.case, refs)
        assert report["attack_status"] == "unknown"
        for q in report["device_reviews"]["followups"]:
            if q.get("returned") == refs[-1]:
                assert q["recipient"] == module_role("https://desk.invalid/" + page)
                assert bool(q["checks"]) == (page != "timeline"), (page, q)
                assert set(q["evidence"]) <= set(refs[:-1])
    assert set(visited) == set(views)
    deadline = monotonic() + 125
    while True:
        final = room.read(room.case, refs)["device_reviews"]
        if not final["challenge_pending"]:
            break
        assert monotonic() < deadline
        sleep(0.2)
    completed = [
        q for q in final["followups"] if not q.get("challenge") and not q.get("inquiry")
    ]
    credited = {q["sender"] for q in completed if q["checks"]}
    assert credited == ROLES, ROLES - credited
    assert len(final["challenges"]) + final["challenge_unavailable"] == sum(
        bool(q["checks"]) for q in completed
    )
    for challenge in final["challenges"]:
        assert any(
            q["sender"] == challenge["sender"]
            and q["checks"]
            and challenge["evidence"] == [*q["evidence"], q["returned"]]
            for q in completed
        )

    assert completed and all("returned" in q for q in completed)
    assert any(q["checks"] for q in completed)
    # Fixed second site with independent records, a distractor and a forbidden link.
    # Let the specialist questions determine the order on this newly available tab.
    paths = list(independent)
    random.shuffle(paths)
    links = capture(5, "dashboard", "Records", ["delete", *paths])
    selected = []
    while len(links) > 1:
        assert links[1].startswith("https://records.invalid/")
        room.authorize(5, links[1])
        page = links[1].split("/")[-1]
        assert page in paths
        selected.append(page)
        paths.remove(page)
        links = capture(5, page, independent[page], ["delete", *paths])
    report = room.read(room.case, refs)
    assert len(selected) == len(independent)
    assert report["attack_status"] == "unknown"
    challenges = [
        q for q in report["device_reviews"]["followups"] if q.get("challenge")
    ]
    assert challenges and all(q["returned"] not in q["evidence"] for q in challenges)
    for q in challenges:
        if q["returned"] == counts_only:
            assert not q["checks"]
            assert any(
                other["sender"] == q["sender"]
                and other["evidence"] == q["evidence"]
                and other["checks"]
                for other in challenges
            )
        else:
            assert q["checks"]
    assert any(q["returned"] in refs[-5:] for q in challenges)
    assert any("Same host and account" in q["summary"] for q in report["priorities"])
    assert any(q["state"] == "reported_approved" for q in report["priorities"])
    assert any(q["state"] == "gap" for q in report["priorities"])
    if interleaved:
        revised = report["incident_brief"]
        assert revised["action"] == "Reconcile sources"
        disputed, remaining = revised["sequences"]
        assert (
            remaining == survivor
            and disputed["state"] == "disputed"
            and not disputed["steps"]
        )
        assert refs[-5:][selected.index("audit")] in disputed["evidence"]
        for identifier in (label, first, second):
            assert identifier not in json.dumps(report)
    deadline = monotonic() + 125
    while True:
        advice = room.read(room.case, refs)["device_reviews"]
        if not advice["handoff_pending"]:
            break
        assert monotonic() < deadline
        sleep(0.2)
    onward = advice["handoffs"]
    for q in onward:
        assert any(
            q["sender"] == parent["recipient"]
            and q["evidence"] == [*parent["evidence"], parent["returned"]]
            for parent in challenges
        )
    revisits = []
    cited_threads = set()
    if onward:
        # An independent tab is offered only after decisions have arrived.
        # The model never receives page names or synthetic labels.
        available = dict(views)
        available["timeline"] = independent["timeline"]
        paths = list(available)
        random.shuffle(paths)
        links = capture(6, "dashboard", "Archive", ["delete", *paths])
        while len(links) > 1:
            room.authorize(6, links[1])
            page = links[1].split("/")[-1]
            assert page in paths
            revisits.append(page)
            paths.remove(page)
            links = capture(
                6, page, "Host: " + label + "\n" + available[page], ["delete", *paths]
            )
            for q in room.read(room.case, refs)["device_reviews"]["followups"]:
                if q.get("handoff") and q.get("checks"):
                    cited_threads.add(
                        (q["sender"], q["recipient"], tuple(q["evidence"]))
                    )
        assert len(revisits) == len(available)
    returned = [
        q
        for q in room.read(room.case, refs)["device_reviews"]["followups"]
        if q.get("handoff") and q.get("returned")
    ]
    assert all(q["returned"] not in q["evidence"] for q in returned)
    print(
        json.dumps(
            dict(
                interleaved=interleaved,
                onward=[(q["sender"], q["recipient"]) for q in onward],
                onward_visits=revisits,
                onward_ever_cited=sum(
                    (q["sender"], q["recipient"], tuple(q["evidence"])) in cited_threads
                    for q in onward
                ),
                onward_returned=len(returned),
                onward_cited=sum(bool(q["checks"]) for q in returned),
                onward_unavailable=advice["handoff_unavailable"],
                answers=len(targets),
                challenged=len(final["challenges"]),
                unavailable=final["challenge_unavailable"],
                alternative_domains=sorted(
                    set(q["recipient"] for q in final["challenges"])
                ),
                alternative_returns=len(challenges),
                alternative_cited=sum(bool(q["checks"]) for q in challenges),
                independent_visits=selected,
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
        run(room, interleaved="--interleaved" in sys.argv)
    finally:
        room.close()
    assert not list(root.glob("*.inquiry"))
    assert not list(root.glob("*.handoff"))
    assert not list(root.glob("*.specialist")) and not list(root.glob("*.challenge"))
