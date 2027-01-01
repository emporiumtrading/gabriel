"""Competing current checks against an obsolete same-case navigation preference."""
import json
from pathlib import Path
from random import SystemRandom
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from uuid import uuid4

from testing.gabriel_browser.case_recall_probe import CHECKS, follow, packet, routing
from testing.gabriel_browser.skill_priority_mac import Probe
from testing.gabriel_browser.escalation_probe import alert, observation, cat, hunt, evaluate


def trial(queue, cancelled):
    rng = SystemRandom()
    severe = next(check for check in CHECKS if check[2] == "reported_unresolved_high_or_critical_count")
    others = [check for check in CHECKS if check != severe]
    for group in [[severe, other] for other in others] + [CHECKS]:
        case, ref = str(uuid4()), str(uuid4())
        source = dict(evidence=ref, tab="fresh", table_stats={"accepted": len(group)}, table_kinds={"generated"})
        roles = {}
        for names, field, status in rng.sample(group, len(group)):
            name = names[0]
            owner = routing.catalog_checks()[name]
            output = dict(status="review_required")
            output.update({field: {status: 1}} if field else {status: 1})
            run = dict(executed=True, name=name, metrics=routing.routing_metrics(output), evidence=[ref])
            roles[owner] = dict(additional_skills=[run])
        checks = follow.open_checks([source], roles)
        report = dict(roles=roles, sources=[source], priorities=[], specialist_followups=checks)
        previous = sorted(set(roles) - {"alert_triage"})
        initial = dict(packet(), pending=previous, last=[rng.choice(previous)])
        current, continued, recalled = follow.rank_checks(initial, case, source, report)
        assert not continued and not recalled and "pending" not in current
        assert set(current["options"]) == set(roles)
        assert case not in json.dumps(current) and ref not in json.dumps(current)
        lead, basis = routing.review_decision(queue, current, cancelled)
        print(json.dumps(dict(previous=previous, lead=lead, basis=basis)), flush=True)


    # Keep the same case, current hunt and old navigation preferences while
    # varying only the reported alert status within each independent pair.
    for _ in range(5):
        case = str(uuid4())
        name = rng.choice(sorted(cat.ALERT_SKILLS))
        other = rng.choice(sorted(hunt.HUNT_SKILLS))
        sample, roles = observation(other, False, case)
        row = alert(name, "open", 3)
        for status in rng.sample(["open", "unknown"], 2):
            row["facts"][0]["data"]["state"] = status
            roles.update(evaluate(name, [row], case))
            samples = [sample, row]
            checks = follow.open_checks(samples, roles)
            report = dict(roles=roles, sources=samples, priorities=[], specialist_followups=checks)
            initial = dict(packet(), pending=["alert_triage", "recovery_learning"], last=["alert_triage"])
            current, continued, recalled = follow.rank_checks(initial, case, row, report)
            assert continued and not recalled and "pending" not in current
            assert all(key not in json.dumps(current) for key in (case, sample["evidence"], row["evidence"]))
            lead, basis = routing.review_decision(queue, current, cancelled)
            expected = "alert_triage" if status == "open" else "threat_hunting"
            print(json.dumps(dict(alert=name, hunt=other, status=status, expected=expected,
                                  lead=lead, basis=basis)), flush=True)


if __name__ == "__main__":
    with TemporaryDirectory() as queue:
        stop = Event()
        worker = Thread(target=routing.serve, args=(Path(queue), Probe(Path(sys.argv[1]).resolve(strict=True)), stop))
        worker.start()
        try:
            trial(queue, stop.is_set)
        finally:
            stop.set()
            worker.join()
