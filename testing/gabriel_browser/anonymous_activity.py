"""Generated incident with a shuffled, entirely unlabeled export and partial witnesses."""
from hashlib import sha256
from random import SystemRandom
from uuid import uuid4

from gabriel.identity import browser_timing
from gabriel.identity.browser_review import pending_checks, pending_roles
from gabriel.identity.browser_sequences import mapping_request
from gabriel.identity.local_investigation import interpret, coordinate
from gabriel.identity.investigation_report import build


def incident():
    rng = SystemRandom()
    host, account, trace = [uuid4().hex for _ in range(3)]
    labels = ["Host", "Account", "Trace ID", "Timestamp", "Category", "Outcome"]
    activities = ["Logon", "File", "Process", "Network"]
    rng.shuffle(activities)
    start = rng.randrange(45)
    rows = [[host, account, trace, f"2026-07-10T10:{start+i:02}:00Z", kind,
             rng.choice(["Blocked", "Success", "Observed"])] for i, kind in enumerate(activities)]

    def table(names, data):
        order = rng.sample(range(6), 6)
        def line(row):
            return "\t".join(row[i] for i in order)
        return "\t\t" + line(names) + "".join("\n\t" + line(row) for row in rng.sample(data, len(data)))

    opaque = table([f"Field{n}" for n in rng.sample(range(100, 999), 6)], rows)
    pair = table(labels, rows[::2])
    swapped = table(labels, [[account, host, *r[2:]] for r in rows[::2]])
    correction = table(labels, [[*rows[1][:-1], "Failure"]])
    return opaque, pair, swapped, correction, table(labels, rows[:1]), rows


def exercise():
    case = str(uuid4())
    opaque, pair, swapped, correction, single, rows = incident()

    def capture(tab, body):
        return interpret(case, tab, str(uuid4()), sha256(body.encode()).hexdigest(),
                         "2026-08-01T12:00:00Z", body,
                         dict(source_url=f"https://{tab}.invalid/events", reported_page_candidates=[],
                              read_only_candidates=[], read_only_candidate_count=0), dict(title="Events", headings=[]))

    a, b, c, d = [capture(tab, body) for tab, body in zip("abcd", (opaque, pair, swapped, correction))]

    def check(samples, state=None):
        report = coordinate(case, samples)
        brief = report["incident_brief"] or {}
        groups = [s for s in brief.get("sequences", []) if s.get("inferred")]
        if not state:
            assert not groups
            if a in samples:
                assert mapping_request(report, "a") == ("unverified", ((a["evidence"],),))
                assert not mapping_request(report, "b")
                assert {"telemetry_health", "dfir_evidence", "threat_hunting"} <= set(pending_roles(report))
                assert set(pending_checks(report)) == {"activitySchema", "activityLog", "activityRecord"}
                assert pending_checks(report, pending_roles(report)) == []
            return
        group, = groups
        assert group["mapping_check"] == state
        assert mapping_request(report, "a")[0] == state
        assert not any(q.get("anonymous_mapping") for q in report["event_questions"])
        assert {a["evidence"], b["evidence"]} <= set(group["evidence"])
        if state == "conflict":
            assert not group["steps"] and d["evidence"] in group["evidence"]
        else:
            assert group["state"] == "provisional"
            _, menu, events = next(stream for stream in browser_timing.streams(samples)
                                   if stream[2][0][2].get("anonymous_mapping"))
            plan = dict(earlier=0, later=1, binding=1, seconds=900)
            measured = browser_timing.measure(dict(menu=menu, plan=plan, single_tab=True), events)
            assert set(measured["evidence"]) == {a["evidence"], b["evidence"]}
            assert "Labeled activity on another tab" in measured["summary"]
            assert [s["time"] for s in group["steps"]] == [row[3] for row in rows]
        text = build(str(uuid4()), samples, report, len(samples))
        assert not any(k in text for k in rows[0][:3])
        assert "Inferred columns" in text and "Another tab matches" in group["detail"]
        assert not a["reported_events"]
        assert not group.get("outcome_checks")

    check([a, b], "partial")
    check([b, a], "partial")
    check([a])
    check([a, capture("x", single)])
    check([a, capture("a", pair)])
    check([a, capture("x", pair.replace(rows[0][2], uuid4().hex))])
    check([a, b, c])
    check([a, c, b])
    check([a, capture("x", single), capture("y", single)])
    check([a, capture("x", pair.replace(rows[0][1], uuid4().hex))])
    check([a, b, d], "conflict")
    check([d, b, a], "conflict")
    check([a, b], "partial")
    check([capture("x", opaque + "\n\tinvalid"), b])
    check([capture("x", opaque.replace("Field", "Decision")), b])



def delegate(model):
    """Verify the local supervisor can request a comparison and retract an inferred timeline."""
    import json
    from gabriel.identity.local_investigation import LocalRoom, module_role
    from testing.gabriel_browser.postgres_recovery import local_model

    room = LocalRoom(uuid4())
    opaque, pair, _, correction, _, rows = incident()
    origin = "https://first.invalid/"
    offers = [origin + page for page in ("alerts", "logs", "evidence", "monitoring")]

    def observe(tab, url, content, links):
        args = dict(lease=tab, evidence=str(uuid4()), content=content,
                    digest=sha256(content.encode()).hexdigest(), when="2026-08-01T12:00:00Z",
                    orientation=dict(source_url=url, read_only_candidates=links,
                                     read_only_candidate_count=len(links), reported_page_candidates=[]),
                    survey=dict(title="Review", headings=[]))
        decision = room.plan(room.case, [], **args)
        args["orientation"]["supervision"] = decision
        ordered = room.record(room.case, **args)
        return decision, ordered

    try:
        with local_model(room, model):
            initial, ordered = observe("one", origin + "events", opaque, offers)
            assert initial["mapping"] == "unverified" and initial["lead"]
            destination = ordered[1]
            assert destination in offers[1:] and module_role(destination) == initial["lead"]
            assert destination in room.routes["one"]
            assert mapping_request(room.report, "one")[0] == "unverified"
            observe("two", "https://second.invalid/evidence", pair, [])
            assert mapping_request(room.report, "one")[0] == "partial"
            assert not room.pending_routes("one")
            follow, _ = observe("one", destination, "Source schema unavailable", [])
            assert follow["mapping"] == "partial" and follow["lead"]
            assert follow["lead"] != initial["lead"]
            assert module_role(room.pending_routes("one")[0]) == follow["lead"]
            observe("two", "https://second.invalid/logs", correction, [])
            assert mapping_request(room.report, "one")[0] == "conflict"
            assert not room.pending_routes("one")
            group, = [g for g in room.report["incident_brief"]["sequences"] if g.get("inferred")]
            assert not group["steps"] and group["mapping_check"] == "conflict"
            # Timing measured on the labeled records alone remains independently reviewable.
            anonymous_ref = room.samples[0]["evidence"]
            assert all(anonymous_ref not in check["evidence"] for check in room.report["timing_checks"])
            assert room.report["incident_brief"]["action"] == "Reconcile sources"
            print(json.dumps(dict(first=initial["lead"], follow_up=follow["lead"],
                                  correction=group["mapping_check"], action=room.report["incident_brief"]["action"])))
    finally:
        room.close()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--model")
    args = parser.parse_args()
    for _ in range(24):
        exercise()
    print("24 shuffled incidents passed across 15 evidence configurations each")
    if args.model:
        delegate(args.model)
