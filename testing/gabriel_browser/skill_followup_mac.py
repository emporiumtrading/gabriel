"""Exercise continued review on generated specialist outputs and simulated menu visits."""
import json
from pathlib import Path
from random import SystemRandom
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread
from uuid import uuid4

from gabriel.identity import hermes_dispatch as routing, specialist_followups as followups
from testing.gabriel_browser.skill_competition_mac import CHECKS, Probe


def controls():
    assert followups.QUESTIONS.keys() == routing.SIGNALS.keys()
    for names, field, status in CHECKS:
        owner = routing.catalog_checks()[names[0]]
        output = {"status": "review_required"}
        output.update({field: {status: 1}} if field else {status: 1})
        check = dict(name=names[0], evidence=["original"], executed=True, metrics=routing.routing_metrics(output))
        roles = {owner: dict(additional_skills=[check])}
        source = dict(tab="a", evidence="original", table_kinds={"generated"}, table_stats=dict(accepted=1))
        initial = followups.open_checks([source], roles)
        assert len(initial) == 1 and initial[0]["owner"] == owner
        assert not followups.open_checks([dict(source, evidence="replacement")], roles)
        for key in ("skipped", "provisional"):
            assert not followups.open_checks([dict(source, table_stats={key: 1, "accepted": 1})], roles)
        check["executed"] = False
        assert not followups.open_checks([source], roles)
        check["executed"] = True
        check["evidence"].append("second")
        for tab in ("a", "b"):
            samples = [source, dict(source, tab=tab, evidence="second")]
            checks = followups.open_checks(samples, roles)
            assert checks[0]["evidence"] == ["original", "second"]
            report = dict(sources=samples, specialist_followups=checks)
            assert bool(followups.outstanding(report, "a", [owner])) == (tab == "a")
            assert not followups.outstanding(report, "a", [])
            assert not followups.outstanding(report, "b", [owner])
        for method in ("registered owner", "sole reporting specialist", "local model priority"):
            sample = dict(routing=dict(supervision=dict(lead=owner, check_routing=method)))
            assert followups.used_model(sample) == (method == "local model priority")


def trial(queue, cancelled):
    registry = routing.catalog_checks()
    ref = str(uuid4())
    roles = {}
    for names, field, status in SystemRandom().sample(CHECKS, len(CHECKS)):
        output = dict(status="review_required")
        output.update({field: {status: 1}} if field else {status: 1})
        check = dict(name=names[0], evidence=[ref], executed=True, metrics=routing.routing_metrics(output))
        roles[registry[names[0]]] = dict(additional_skills=[check])
    source = dict(evidence=ref, tab="one", table_kinds={"generated"}, table_stats=dict(accepted=13))
    sources = [source]
    remaining = list(roles)
    visits = []
    while remaining:
        current = str(uuid4())
        sources.append(dict(evidence=current, tab="one", table_stats={}))
        checks = followups.open_checks(sources, roles)
        assert len(checks) == 13 and all(item["evidence"] == [ref] for item in checks)
        report = dict(sources=sources, specialist_followups=checks)
        packet = dict(options=remaining[:], conflict=False, prior=[], gaps=[], last=visits[-1:])
        assert not followups.resume(packet, report, "other", current)
        assert followups.resume(packet, report, "one", current)
        assert set(packet["options"]) == set(remaining) and ref not in json.dumps(packet)
        lead, basis = routing.review_decision(queue, packet, cancelled)
        assert lead in remaining, (lead, remaining)
        print(json.dumps(dict(remaining=len(remaining), lead=lead, basis=basis)), flush=True)
        remaining.remove(lead)
        visits.append(lead)
    assert visits[0] == "alert_triage" and set(visits) == routing.ROLES
    assert not followups.open_checks(sources[1:], roles)


if __name__ == "__main__":
    controls()
    with TemporaryDirectory() as queue:
        stop = Event()
        worker = Thread(target=routing.serve, args=(Path(queue), Probe(Path(sys.argv[1]).resolve(strict=True)), stop))
        worker.start()
        try:
            trial(queue, stop.is_set)
        finally:
            stop.set()
            worker.join()
