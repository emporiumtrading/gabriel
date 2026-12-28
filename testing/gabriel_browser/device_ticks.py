"""Synthetic scheduler exercise. Never wait on model state to advance the case."""
import json
from random import SystemRandom
from time import monotonic, sleep
from uuid import uuid4

from gabriel.identity.local_investigation import LocalRoom
from test_device_review import navigation


def run(room):
    random = SystemRandom()
    host = "unit-" + uuid4().hex[:8]
    views = {
        "alerts": "High alert open",
        "audit": "\t\tHost\tIdentity event\tAuthorized\n\t"
        + host
        + "\tPrivilege grant\tUnknown",
        "events": "Failed login: 6",
        "monitoring": "Telemetry missing",
        "timeline": "\t\tHost\tTimeGenerated\tAccountName\tEvent Type\tResult\n\t"
        + host
        + "\t2026-01-01T01:03:00Z\tStaff-24\tFile\tObserved",
        "cloud": "Policy drift detected",
        "threats": "Indicator match valid until 2028-04-18T00:00:00Z",
        "exposure": "High exposure: reachable",
        "dependencies": "Response dependency check failed",
        "backups": "Restore check failed",
        "endpoints": "Memory dump SHA256: " + uuid4().hex + uuid4().hex,
        "detections": "Benign detection trial: expected miss, observed match",
        "evidence": "Memory dump SHA256: " + uuid4().hex + uuid4().hex,
        "health": "Telemetry missing",
        "logs": "Failed login: 2",
    }
    names = list(views)
    random.shuffle(names)
    refs, queues, ticks = [], {}, []
    start = monotonic()
    for tab in range(3):
        pages = names[tab::3]
        data = navigation(
            tab, "dashboard", "\n".join(views[p] for p in pages), ["delete", *pages]
        )
        refs.append(data["evidence"])
        queues[tab] = room.record(room.case, **data)[1:]
        assert len(queues[tab]) == len(pages)
    for tick in range(3):
        sleep(max(0, start + tick * 30 - monotonic()))
        visits = []
        for tab, queue in queues.items():
            hints = room.pending_routes(tab)
            assert set(hints) <= set(queue)
            prior = list(queue)
            queue[:] = hints + [u for u in prior if u not in hints]
            # The dashboards are already captured during the first interval.
            for _ in range(1 if tick == 0 else 2):
                url = queue.pop(0)
                room.authorize(tab, url)
                page = url.rsplit("/", 1)[1]
                data = navigation(tab, page, views[page])
                refs.append(data["evidence"])
                room.record(room.case, **data)
                visits.append(
                    dict(
                        tab=tab,
                        page=page,
                        suggested=url in hints,
                        moved=prior.pop(0) != url,
                    )
                )
        report = room.read(room.case, refs)
        advice = report["device_reviews"]
        assert report["attack_status"] == "unknown"
        ticks.append(
            dict(
                tick=tick,
                visits=visits,
                ready=sum(r["state"] == "ready" for r in advice["results"].values()),
                pending=advice["pending"],
                cited=sum(bool(q.get("checks")) for q in advice["followups"]),
                challenges=len(advice["challenges"]),
                cited_challenges=sum(
                    bool(q.get("checks")) and q.get("challenge", False)
                    for q in advice["followups"]
                ),
            )
        )
    assert all(not q for q in queues.values())
    print(json.dumps(ticks))


if __name__ == "__main__":
    room = LocalRoom(uuid4())
    try:
        run(room)
    finally:
        room.close()
