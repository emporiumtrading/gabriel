"""Blind local routing check with randomized destinations and synthetic events."""
import json
import sys
from random import SystemRandom
from uuid import uuid4

from gabriel.identity.hermes_dispatch import ROLES
from gabriel.identity.investigation_report import build
from gabriel.identity.local_investigation import LocalRoom, coordinate


def trial(category, decisions, restart=False):
    memories = set()
    room = LocalRoom(uuid4())
    rng = SystemRandom()
    host, account, trace = "desk-" + uuid4().hex[:7], "staff-" + uuid4().hex[:7], uuid4().hex
    header = "\t\tComputer\tTimeGenerated\tAccountName\tEvent Type\tResult\tTrace ID"

    def event(minute, kind, outcome):
        return f"\t{host}\t2026-01-01T07:{minute:02}:00Z\t{account}\t{kind}\t{outcome}\t{trace}"

    def capture(tab, content, routes=None, url=None):
        routes = routes or {}
        args = dict(lease=tab, evidence=str(uuid4()), digest="a"*64,
                    when="2026-01-02T00:00:00Z", content=content,
                    orientation=dict(source_url=url or f"https://{tab}.invalid/overview", reported_page_candidates=[],
                                     read_only_candidates=list(routes), candidate_roles=routes,
                                     read_only_candidate_count=len(routes)),
                    survey=dict(title="Inventory", headings=[]))
        if routes or memories:
            args["orientation"]["supervision"] = room.plan(room.case, [], operations=memories, **args)
        return room.record(room.case, **args)

    try:
        operation = uuid4().hex
        success = event(15, category, "Success") + "\t" + operation
        capture("recent", header + "\tOperation ID\n" + success)
        rows = [event(i, "Process" if category != "Process" else "File", "Observed") for i in range(1, 15)]
        rows.append(event(0, category, rng.choice(["Blocked", "Failure"])))
        rng.shuffle(rows)
        capture("archive", "\n".join([header, *rows]))
        old_refs = []
        if restart:
            states = {}
            coordinate(room.case, room.samples, operation_states=states)
            memories.update(k for k, unresolved in states.items() if unresolved)
            assert len(memories) == 1
            old_refs = [s["evidence"] for s in room.samples]
            room.close()
            room = LocalRoom(room.case)
            capture("fresh", header + "\tOperation ID\n" + success)
            assert room.report["incident_brief"]["action"] == "Verify operation authorization"
        routes = {"https://desk.invalid/docs/view-" + uuid4().hex[:7]: role
                  for role in rng.sample(sorted(ROLES), 13)}
        views = capture("desk", "Inventory", routes)
        assert set(views[1:]) == set(routes)
        decision = room.report["sources"][-1]["routing"]["supervision"]
        report = build(room.run_id, room.samples, room.report, len(room.samples))
        assert not any(value in report for value in (host, account, trace))
        retained = [minute for minute in range(16) if f"07:{minute:02}:00Z · " in report]
        assert retained == ([15] if restart else list(range(16)))
        pending = room.pending_routes("desk")
        # Return an audit record from the actual first permitted destination.
        # Vary only its decision and present fresh choices on a different tab.
        assert pending and pending[0] == views[1]
        room.authorize("desk", views[1])
        audit = header + "\tOperation ID\tAuthorized\n" + success + "\t"
        capture("desk", audit + decisions[0], url=views[1])
        if len(decisions) > 1:
            capture("other", audit + decisions[1])
        next_routes = {"https://review.invalid/docs/view-" + uuid4().hex[:7]: role
                       for role in rng.sample(sorted(ROLES), 13)}
        next_views = capture("review", "Inventory", next_routes)
        followup = room.report["sources"][-1]["routing"]["supervision"]
        brief = room.report["incident_brief"]
        (assessment,) = [q for q in room.report["event_questions"] if q.get("outcome_change")]
        updated = build(room.run_id, room.samples, room.report, len(room.samples))
        assert not any(value in updated for value in (host, account, trace, operation))
        assert not any(ref in json.dumps(room.report) or ref in updated for ref in old_refs)
        if restart:
            assert assessment["resumed_operation"] and "blocked at" not in updated
            assert len(assessment["evidence"]) == 1 + len(decisions)
        assert brief["action"] in updated and room.report["attack_status"] == "unknown"
        capture("amendment", header + "\n" + event(15, category, "Failure"))
        assert not any(q.get("outcome_change") for q in room.report["event_questions"])
        assert not room.pending_routes("desk")
        assert not room.pending_routes("review")
        return dict(opinion=assessment.get("model_action"), agrees=assessment.get("agreement"),
                    decisions=decisions, followup=followup.get("lead"),
                    next_view=next_routes[next_views[1]], action=brief["action"],
                    category=category, options=list(routes.values()), lead=decision.get("lead"),
                    initial_view=routes[views[1]], pending_owner=routes[pending[0]] if pending else None, retained=len(retained), restarted=restart,
                    withdrawn=True, remaining=len(room.pending_routes("desk")))
    finally:
        room.close()


if __name__ == "__main__":
    restart = sys.argv[1:] == ["--restart"]
    expected = {"Logon": "identity_access", "Network": "threat_hunting",
                "Process": "threat_hunting", "File": "dfir_evidence"}
    results = []
    outcomes = {
        ("Yes",): ("dfir_evidence", "Verify approval provenance"),
        ("No",): ("alert_triage", "Prompt review"),
        ("Unknown",): ("telemetry_health", "Check later successes"),
        ("Yes", "No"): ("incident_scoping", "Reconcile sources"),
    }
    for kind, decisions in zip(expected, SystemRandom().sample(list(outcomes), 4)):
        result = trial(kind, decisions, restart)
        print(json.dumps(result), flush=True)
        results.append(result)
    assert all(row["lead"] == row["initial_view"] == row["pending_owner"] == expected[row["category"]]
               for row in results)
    for row in results:
        role, action = outcomes[row["decisions"]]
        if restart and row["decisions"] == ("Unknown",):
            action = "Verify operation authorization"
        assert row["agrees"] and row["action"] == action and row["followup"] == row["next_view"] == role
