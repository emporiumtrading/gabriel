"""Blind local routing check with randomized destinations and synthetic events."""
import json
from random import SystemRandom
from uuid import uuid4

from gabriel.identity.hermes_dispatch import ROLES
from gabriel.identity.investigation_report import build
from gabriel.identity.local_investigation import LocalRoom


def trial(category):
    room = LocalRoom(uuid4())
    rng = SystemRandom()
    host, account, trace = "desk-" + uuid4().hex[:7], "staff-" + uuid4().hex[:7], uuid4().hex
    header = "\t\tComputer\tTimeGenerated\tAccountName\tEvent Type\tResult\tTrace ID"

    def event(minute, kind, outcome):
        return f"\t{host}\t2026-01-01T07:{minute:02}:00Z\t{account}\t{kind}\t{outcome}\t{trace}"

    def capture(tab, content, routes=None):
        routes = routes or {}
        args = dict(lease=tab, evidence=str(uuid4()), digest="a"*64,
                    when="2026-01-02T00:00:00Z", content=content,
                    orientation=dict(source_url=f"https://{tab}.invalid/overview", reported_page_candidates=[],
                                     read_only_candidates=list(routes), candidate_roles=routes,
                                     read_only_candidate_count=len(routes)),
                    survey=dict(title="Inventory", headings=[]))
        if routes:
            args["orientation"]["supervision"] = room.plan(room.case, [], **args)
        return room.record(room.case, **args)

    try:
        capture("recent", header + "\n" + event(15, category, "Success"))
        rows = [event(i, "Process" if category != "Process" else "File", "Observed") for i in range(1, 15)]
        rows.append(event(0, category, rng.choice(["Blocked", "Failure"])))
        rng.shuffle(rows)
        capture("archive", "\n".join([header, *rows]))
        routes = {"https://desk.invalid/docs/view-" + uuid4().hex[:7]: role
                  for role in rng.sample(sorted(ROLES), 13)}
        views = capture("desk", "Inventory", routes)
        assert set(views[1:]) == set(routes)
        decision = room.report["sources"][-1]["routing"]["supervision"]
        report = build(room.run_id, room.samples, room.report, 3)
        assert not any(value in report for value in (host, account, trace))
        assert all(f"07:{minute:02}:00Z · " in report for minute in range(16))
        pending = room.pending_routes("desk")
        capture("amendment", header + "\n" + event(15, category, "Failure"))
        assert not any(q.get("outcome_change") for q in room.report["event_questions"])
        assert not room.pending_routes("desk")
        return dict(category=category, options=list(routes.values()), lead=decision.get("lead"),
                    initial_view=routes[views[1]], pending_owner=routes[pending[0]] if pending else None, retained=16,
                    withdrawn=True, remaining=len(room.pending_routes("desk")))
    finally:
        room.close()


if __name__ == "__main__":
    expected = {"Logon": "identity_access", "Network": "threat_hunting",
                "Process": "threat_hunting", "File": "dfir_evidence"}
    results = []
    for kind in expected:
        result = trial(kind)
        print(json.dumps(result), flush=True)
        results.append(result)
    assert all(row["lead"] == row["initial_view"] == row["pending_owner"] == expected[row["category"]]
               for row in results)
