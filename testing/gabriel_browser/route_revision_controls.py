"""Exercise queue ordering at the boundary between case evidence and navigation."""
from hashlib import sha256
import os
from unittest.mock import patch
from uuid import uuid4

from gabriel.identity import browser_sequences
from gabriel.identity.local_investigation import LocalRoom, MODULES


def exercise():
    with patch.dict(os.environ, {"GABRIEL_DEVICE_QUEUE": "", "GABRIEL_HERMES_QUEUE": ""}):
        room = LocalRoom(uuid4())
    tab, other, ref, update = [str(uuid4()) for _ in range(4)]
    origin = f"https://{uuid4().hex}.invalid/"
    routes = {role: origin + labels.split()[0] for role, labels in MODULES.items()}
    room.routes[tab].update(routes.values())
    source = dict(tab=tab, evidence=ref, candidates={})
    second = dict(tab=other, evidence=update, candidates={})
    room.samples = [source, second]
    report = room.report = dict(sources=room.samples, deliveries=[], token_reviews=[])

    def choose(role, **kwargs):
        plan = dict(lead=role, **kwargs)
        source["routing"] = dict(supervision=plan)
        room.decisions[ref] = plan.copy()

    def pending():
        assert not room.pending_routes(other)
        return room.pending_routes(tab)

    # Both questions remain open. A withdrawn preference must no longer
    # displace the first question, even if its destination is independently eligible.
    health, evidence = routes["telemetry_health"], routes["dfir_evidence"]
    report["event_questions"] = [dict(owner=owner, outcome_change=True)
                                 for owner in ("telemetry_health", "dfir_evidence")]
    choose("dfir_evidence", mapping="partial")
    chain = dict(inferred=True, evidence=[ref], mapping_check="partial")
    report["incident_brief"] = dict(sequences=[chain])
    room.mapping_bindings[ref] = browser_sequences.mapping_request(report, tab)
    assert pending() == [evidence, health]
    chain["evidence"].append(update)
    assert pending() == [health, evidence], "changed citations retained priority"
    report["event_questions"].clear()
    assert not pending(), "stale mapping nominated a sibling"
    chain["evidence"].pop()
    assert pending() == [evidence]
    chain["mapping_check"] = "consistent"
    assert not pending()
    room.mapping_bindings.clear()
    assert not pending(), "missing binding treated as live"

    report["event_questions"] = [dict(owner="alert_triage", outcome_change=True)]
    for role, url in routes.items():
        if role == "alert_triage":
            continue
        report["event_questions"].append(dict(owner=role, outcome_change=True))
        choose(role)
        assert pending() == [url, routes["alert_triage"]]
        room.decisions.pop(ref)
        assert pending() == [routes["alert_triage"], url]
        report["event_questions"].pop()
    report["event_questions"].clear()
    for role, url in routes.items():
        choose(role)
        assert pending() == [url]
        room.coverage.visited[tab] = {sha256(url.encode()).digest()}
        assert not pending()
        room.coverage.visited.clear()
    room.close()
    print("Changed citations, resolved findings, missing bindings and all 13 role routes passed")


if __name__ == "__main__":
    exercise()
