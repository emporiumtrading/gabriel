"""Generated paired endpoint reports without a shared trace or session key."""
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from random import SystemRandom
from uuid import uuid4

from gabriel.identity.local_investigation import LocalRoom, coordinate, interpret
from gabriel.identity.investigation_report import build


def incident():
    rng = SystemRandom()
    left, right, user, other = (uuid4().hex for _ in range(4))
    first, second = rng.sample(range(4096, 65536), 2)
    port = rng.randrange(1024, 65535)
    epoch = datetime(2026, 4, 8, tzinfo=timezone.utc) + timedelta(seconds=rng.randrange(36000))

    def table(offset, host, session, kind, direction=None, peer=None, status="Success", who=user, service=port):
        fields = dict(Computer=host, LogonId=hex(session), AccountName=who, Activity=kind, Result=status,
                      Timestamp=(epoch + timedelta(seconds=offset)).isoformat())
        if direction:
            fields[direction + " host"] = peer
            fields["Destination port"] = str(service)
        names = rng.sample(list(fields), len(fields))
        return "\t\t" + "\t".join(names) + "\n\t" + "\t".join(fields[n] for n in names)

    def incoming(offset=10, **kw):
        return table(offset, right, second, "Logon", "Source", left, **kw)

    pages = dict(process=table(-20, left, first, "Process"),
                 outgoing=table(0, left, first, "Network", "Destination", right),
                 incoming=incoming(), file=table(80, right, second, "File"))
    variants = dict(denied=incoming(status="Blocked"), reversed=incoming(-1), tied=incoming(0),
                    expired=incoming(61), boundary=incoming(60), wrong_user=incoming(who=other),
                    wrong_port=incoming(service=port-1), malformed=incoming(service=65536),
                    wrong_peer=incoming().replace(left, other), duplicate=incoming(25),
                    unrelated=table(80, right, first, "File"),
                    reused=table(70, right, second, "Process", who=other))
    alternatives = {
        "identity_access": (10, right, "Logon", "Source", other, user),
        "threat_hunting": (0, left, "Network", "Destination", other, user),
        "incident_scoping": (0, left, "Network", "Destination", right, other),
    }
    for session, (role, (anchor, host, kind, direction, peer, principal)) in enumerate(alternatives.items(), 70000):
        for suffix, offset, local_session, owner, outcome in (
            ("activity", 875, session, principal, "Success"),
            ("blocked", 875, session, principal, "Blocked"),
            ("late_activity", -1, session, principal, "Success"),
            ("other_session", 875, session + 50, principal, "Success"),
            ("reused", 880, session, uuid4().hex, "Success"),
            ("tied", 900, session, principal, "Success"),
        ):
            variants[role+suffix] = table(anchor + offset, host, local_session, "Process", status=outcome, who=owner)
        for suffix, offset, outcome in [("", 900, "Success"), ("late", 901, "Success"),
                                        ("denied", 900, "Blocked"), ("earlier", -900, "Success")]:
            variants[role+suffix] = table(anchor + offset, host, session, kind, direction, peer,
                                          status=outcome, who=principal)
    return pages, variants, (left, right, user, other)


def check():
    pages, variants, keys = incident()
    case = str(uuid4())

    def run(replace=None, extra=None, same_tab=False):
        data = dict(pages, **(replace or {}))
        if extra:
            data.update(extra)
        samples = []
        for name in SystemRandom().sample(list(data), len(data)):
            tab = "a" if same_tab or name in ("outgoing", "process") else "b"
            body = data[name]
            samples.append(interpret(case, tab, str(uuid4()), sha256(body.encode()).hexdigest(),
                                     "2026-08-01T12:00:00Z", body,
                                     dict(source_url=f"https://{tab}.invalid/events", reported_page_candidates=[],
                                          read_only_candidates=[], read_only_candidate_count=0),
                                     dict(title="Events", headings=[])))
        report = coordinate(case, samples)
        text = build(str(uuid4()), samples, report, len(samples))
        assert not any(key in text for key in keys)
        return report, text

    report, text = run()
    lead, = report["peer_activity"]
    assert lead["state"] == "candidate" and len(lead["evidence"]) == 4
    assert [s["category"] for s in lead["steps"]] == ["process", "network", "authentication", "file"]
    assert report["incident_brief"]["action"] == "Verify cross-host activity"
    assert all(s["time"] in text for s in lead["steps"])
    assert "Cross-host activity" in text and report["attack_status"] == "unknown"
    for key in ("denied", "reversed", "tied", "expired", "wrong_user", "wrong_port", "malformed", "wrong_peer"):
        assert not any(g["steps"] for g in run(dict(incoming=variants[key]))[0]["peer_activity"]), key
    assert not any(g["steps"] for g in run(same_tab=True)[0]["peer_activity"])
    for key in ("duplicate", "denied", "reused", "malformed"):
        group, = run(extra=dict(correction=variants[key]))[0]["peer_activity"]
        assert group["state"] == "disputed" and not group["steps"], key
    group, = run(dict(file=variants["unrelated"]))[0]["peer_activity"]
    assert len(group["steps"]) == 3
    group, = run(dict(incoming=variants["boundary"]))[0]["peer_activity"]
    assert len(group["steps"]) == 4


def navigation():
    room = LocalRoom(uuid4())
    pages, _, _ = incident()

    def observe(tab, page, body):
        room.record(room.case, lease=tab, evidence=str(uuid4()), content=body,
                    digest=sha256(body.encode()).hexdigest(), when="2026-08-01T12:00:00Z",
                    orientation=dict(source_url=f"https://{tab}.invalid/{page}",
                                     read_only_candidates=[], read_only_candidate_count=0,
                                     reported_page_candidates=[]), survey=dict(title="Review", headings=[]))

    try:
        observe("first", "events", pages["outgoing"])
        observe("second", "monitoring", "Review")
        origin = "https://second.invalid/"
        audit, hunting = origin + "audit", origin + "hunting"
        room.routes["second"].update((audit, hunting))
        assert room.pending_routes("second") == [audit]
        assert not room.pending_routes("unknown")
        room.routes["second"].remove(audit)
        assert room.pending_routes("second") == [hunting]
        observe("second", "hunting", pages["incoming"])
        room.routes["second"].add(audit)
        assert not room.pending_routes("second")
        assert room.report["peer_activity"][0]["state"] == "candidate"
    finally:
        room.close()



def delegate(model):
    from gabriel.identity.field_review import PEER_CHECKS
    from gabriel.identity.local_investigation import module_role
    from testing.gabriel_browser.postgres_recovery import local_model
    import json

    pages, variants, keys = incident()
    room = LocalRoom(uuid4())
    decisions = []

    def record(tab, page, content, check):
        origin = f"https://{tab}.invalid/"
        links = [origin + x for x in ("audit", "monitoring", "evidence", "incidents", "hunting", "backups")]
        args = dict(lease=tab, evidence=str(uuid4()), content=content, when="2026-08-01T12:00:00Z",
                    digest=sha256(content.encode()).hexdigest(), survey=dict(title="Events", headings=[]),
                    orientation=dict(source_url=origin+page, read_only_candidates=links,
                                     read_only_candidate_count=len(links), reported_page_candidates=[]))
        plan = room.plan(room.case, [], **args)
        assert plan.get("peer_check") == check, (check, plan.get("peer_check"))
        assert plan["lead"] in PEER_CHECKS[check][1]
        assert not any(k in json.dumps(plan) for k in keys)
        args["orientation"]["supervision"] = plan
        ordered = room.record(room.case, **args)
        assert ordered[1] in links and module_role(ordered[1]) == plan["lead"]
        decisions.append(dict(question=check, specialist=plan["lead"], selected=ordered[1].split("/")[-1]))

    try:
        with local_model(room, model):
            record("one", "events", pages["outgoing"], "destination")
            record("two", "logs", pages["incoming"], "candidate")
            assert len(room.report["peer_activity"][0]["steps"]) == 2
            record("three", "events", variants["denied"], "disputed")
            assert not room.report["peer_activity"][0]["steps"]
            assert room.report["incident_brief"]["action"] == "Reconcile sources"
            print(json.dumps(decisions))
    finally:
        room.close()


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--model")
    args = parser.parse_args()
    for _ in range(20):
        check()
    navigation()
    print("Cross-tab role priority, fallback and withdrawal passed")
    print("20 randomized cross-host incidents passed under 16 configurations each")
    if args.model:
        delegate(args.model)
