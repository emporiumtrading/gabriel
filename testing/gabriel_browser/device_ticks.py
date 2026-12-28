"""Synthetic scheduler exercise. Never wait on model state to advance the case."""
import json
import sys
from random import SystemRandom
from time import monotonic, sleep
from uuid import uuid4

from gabriel.identity.local_investigation import LocalRoom
from test_device_review import navigation


def run(room, *, linked=False, alternate=False):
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
    if linked:
        # Assign paired records before shuffling. Each pair may land on the
        # same tab. The room never sees the expected owners or outcomes.
        incident = "chg-" + uuid4().hex[:9]
        trace = uuid4().hex
        digest = uuid4().hex + uuid4().hex
        for page, approval in (("audit", "Unknown"), ("cloud", "No")):
            views[
                page
            ] += f"\n\t\tHost\tIncident ID\tIdentity event\tAuthorized\n\t{host}\t{incident}\tPrivilege grant\t{approval}"
        for page, state in (("monitoring", "Missing"), ("health", "Available")):
            views[
                page
            ] = f"\t\tHost\tLog source\tCoverage\n\t{host}\tSource-44\t{state}"
        for page, minute, category in (
            ("events", 2, "Process"),
            ("timeline", 7, "File"),
        ):
            views[
                page
            ] += f"\n\t\tHost\tTrace ID\tTimestamp\tCategory\tOutcome\n\t{host}\t{trace}\t2026-01-01T04:0{minute}:00Z\t{category}\tObserved"
        for page, state in (("endpoints", "Complete"), ("evidence", "Gap")):
            views[page] = (
                "\t\tEvent time\tEntity ID\tArtifact kind\tArtifact digest\tState\tIntegrity\tCustody\tRecord count\tClock state\tAuthorized\n"
                f"\t2026-01-01T01:00:00Z\tunit-61\tMemory dump\t{digest}\tPresent\tMatch\t{state}\t2\tVerified\tYes"
            )
        if alternate:
            # Different event sequence, approval status, collection state and custody.
            views["audit"] = views["audit"].replace("Privilege grant", "MFA disabled")
            views["cloud"] = views["cloud"].replace(
                "Privilege grant\tNo", "MFA disabled\tYes"
            )
            views["monitoring"] = views["monitoring"].replace("Missing", "Stale")
            views["events"] = views["events"].replace(
                "Process\tObserved", "Network\tFailure"
            )
            views["timeline"] = views["timeline"].replace(
                "File\tObserved", "Authentication\tBlocked"
            )
            views["evidence"] = views["evidence"].replace(
                "Match\tGap", "Mismatch\tUnknown"
            )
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
                linked=linked,
                comparisons_by_role=[
                    (c["owner"], c["state"]) for c in report["comparisons"]
                ],
                visits=visits,
                ready=sum(r["state"] == "ready" for r in advice["results"].values()),
                pending=advice["pending"],
                cited=sum(
                    bool(q.get("checks"))
                    for q in advice["followups"]
                    if not q.get("inquiry")
                ),
                inquiries=advice["inquiries"],
                inquiry_pending=advice["inquiry_pending"],
                inquiry_unavailable=advice["inquiry_unavailable"],
                inquiry_returns=[
                    (q["recipient"], q.get("checks"))
                    for q in advice["followups"]
                    if q.get("inquiry") and q.get("returned")
                ],
                challenges=len(advice["challenges"]),
                comparison_states=[c["state"] for c in advice["comparisons"]],
                comparison_details=[c["summary"] for c in advice["comparisons"]],
                challenge_roles=[q["recipient"] for q in advice["challenges"]],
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
        run(room, linked="--linked" in sys.argv, alternate="--alternate" in sys.argv)
    finally:
        room.close()
