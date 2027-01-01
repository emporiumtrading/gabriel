"""Offline trial. Reveal a view only when the case room requests its route."""
import json
from random import SystemRandom
from time import monotonic, sleep
from uuid import uuid4

from gabriel.identity.local_investigation import LocalRoom
from test_browser_comparisons import approval, coverage
from test_browser_sequences import row
from test_device_review import navigation


def trial(room):
    rng = SystemRandom()
    host = "node-" + uuid4().hex[:8]
    incident = "chg-" + uuid4().hex[:7]
    trace = uuid4().hex
    start = rng.randrange(5, 39)

    def event(kind, offset):
        return row(kind, start + offset, trace, host=host)

    first = event("Authentication", 0)
    last = event("File", 9)
    dashboards = [
        [
            first,
            approval("Yes", incident, host),
            coverage("West", "Available", host),
            "High alert open",
            "Telemetry missing",
            "Policy drift detected",
        ],
        [
            last,
            approval("Unknown", incident, host),
            coverage("West", "Missing", host),
            "Response dependency check failed",
            "Restore check failed",
            "High exposure: reachable",
        ],
        [
            "Benign detection trial: expected miss, observed match",
            "Memory dump SHA256: " + uuid4().hex * 2,
            "Indicator match valid until 2028-04-18T00:00:00Z",
            "Failed login: 9",
        ],
    ]
    views = {
        "audit": approval("No", incident, host),
        "health": coverage("West", "Stale", host),
        "monitoring": coverage("West", "Missing", host),
        "status": coverage("East", "Stale", host),
        "timeline": event("Process", 4),
        "incidents": first,
        "events": event("Network", 7),
        "alerts": "High alert resolved",
        "cloud": "Policy drift detected",
        "exposure": "High exposure: reachable",
        "dependencies": "Response dependency check failed",
        "backups": "Restore check failed",
        "evidence": "Overview",
        "threats": "Overview",
        "detections": "Overview",
        "endpoints": "Overview",
    }
    pages = list(views)
    rng.shuffle(pages)
    refs = []
    visits = {}
    decisions = []
    choices = []

    def capture(data):
        if room.queue:
            plan = room.plan(room.case, [], **data)
            data["orientation"]["supervision"] = plan
            decisions.append(plan["lead"])
        room.record(room.case, **data)

    for tab, lines in enumerate(dashboards):
        rng.shuffle(lines)
        data = navigation(tab, "overview", "\n".join(lines), pages[tab::3] + ["delete"])
        refs.append(data["evidence"])
        capture(data)

    def feed():
        return room.read(room.case, refs)["device_reviews"]

    deadline = monotonic() + 150
    while True:
        if monotonic() > deadline:
            raise TimeoutError("Queue did not settle")
        info = feed()
        if any(
            info[k]
            for k in (
                "pending",
                "inquiry_pending",
                "challenge_pending",
                "handoff_pending",
            )
        ):
            sleep(0.25)
            continue
        selected = []
        for tab in range(3):
            hints = room.pending_routes(tab)
            if hints:
                if room.queue and len(hints) > 1:
                    latest = next(
                        s for s in reversed(room.samples) if s["tab"] == str(tab)
                    )
                    lead = latest["routing"].get("supervision", {}).get("lead")
                    choices.append((lead, [url.rsplit("/", 1)[1] for url in hints]))
                selected.append((tab, hints[0]))
        if not selected:
            break
        for tab, url in selected:
            page = url.split("/")[-1]
            assert page in views and page not in visits.values()
            room.authorize(tab, url)
            remaining = [
                p for p in pages[tab::3] if p != page and p not in visits.values()
            ]
            data = navigation(tab, page, views[page], remaining)
            visits[data["evidence"]] = page
            refs.append(data["evidence"])
            capture(data)
    report = room.read(room.case, refs)
    assert report["attack_status"] == "unknown"
    transitions = [
        (visits[q["returned"]], q["return_review"]["state"])
        for q in info["followups"]
        if q.get("return_review")
    ]
    print(
        json.dumps(
            dict(
                ready=sum(x["state"] == "ready" for x in info["results"].values()),
                questions=[q["recipient"] for q in info["inquiries"]],
                unavailable=info["inquiry_unavailable"],
                visits=list(visits.values()),
                shared=len(room.handoffs.shared),
                requests=len(room.handoffs.packets),
                supervision=decisions,
                choices=choices,
                returns=transitions,
                onward=[
                    (visits[q["evidence"][-1]], q["recipient"])
                    for q in info["handoffs"]
                ],
                action=report["incident_brief"]["action"],
                steps=[
                    [x["category"] for x in seq["steps"]]
                    for seq in report["incident_brief"]["sequences"]
                ],
            )
        )
    )
    assert all(
        state != "additional" or page in ("timeline", "health", "audit")
        for page, state in transitions
    )


if __name__ == "__main__":
    room = LocalRoom(uuid4())
    try:
        trial(room)
    finally:
        room.close()
