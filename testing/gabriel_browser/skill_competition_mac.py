"""Local queue exercise with synthetic skill output, no live captures."""
import json
from pathlib import Path
from random import SystemRandom
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread

from gabriel.identity import hermes_dispatch as routing
from testing.gabriel_browser.skill_priority_mac import CASES, Probe

CHECKS = [(names, None, metric) for names, metric in CASES] + [
    (["assess_cloud_storage_exposure"], "path_status_counts", "reported_write_exposure"),
    (["assess_misconfiguration_risk"], "status_counts", "reported_control_gap"),
    (["assess_disaster_recovery_readiness"], "status_counts", "readiness_evidence_incomplete"),
    (["analyze_amcache_shimcache"], "status_counts", "reported_integrity_mismatch"),
    (["analyze_command_control_beaconing"], "status_counts", "reported_activity_authority_unknown"),
    (["analyze_domain_dns_reputation"], "status_counts", "expired_assertion"),
    (["analyze_incident_entry_point"], None, "unverified_clock_count"),
    (["review_artifact_review_reconciliation"], "status_counts", "reported_assertions_conflict_unresolved"),
]


def projection(group, active):
    registry = routing.catalog_checks()
    roles = {}
    for names, field, metric in group:
        owner = registry[names[0]]
        checks = []
        for name in names:
            assert registry[name] == owner
            count = int(name in active)
            output = dict(status="review_required", findings=["private example"])
            if field:
                output[field] = {metric: count, "private example": 9}
            else:
                output[metric] = count
            checks.append(dict(name=name, executed=True, evidence=["view"],
                               metrics=routing.routing_metrics(output)))
        roles[owner] = dict(additional_skills=checks)
    report = dict(roles=roles)
    packet = dict(options=sorted(registry.values()), conflict=False, last=[], prior=[], gaps=[])
    routing.bind_checks(packet, routing.cited_checks(report, "view"), report, "view")
    assert "private example" not in json.dumps(packet)
    assert set(packet["options"]) == set(roles)
    assert len(json.dumps(packet).encode()) <= 4096
    return routing.validated(packet)


def run(model):
    rng = SystemRandom()
    order = rng.sample(CHECKS, len(CHECKS))
    registry = routing.catalog_checks()
    assert {registry[names[0]] for names, _, _ in order} == routing.ROLES
    with TemporaryDirectory() as queue:
        stop = Event()
        worker = Thread(target=routing.serve, args=(Path(queue), Probe(model), stop))
        worker.start()
        grades = []
        try:
            for group in [*zip(order, order[1:] + order[:1]), order]:
                for names, _, _ in group:
                    packet = projection(group, {names[0]})
                    expected = registry[names[0]]
                    lead, basis = routing.review_decision(queue, packet, stop.is_set)
                    print(json.dumps(dict(choices=packet["options"] if len(group)==2 else "all",
                                          issue=expected, lead=lead, basis=basis)), flush=True)
                    grades.append(lead == expected and basis == "sole reporting specialist")
            for other in order:
                if other == CHECKS[0]:
                    continue
                packet = projection(order, {CHECKS[0][0][0], other[0][0]})
                lead, basis = routing.review_decision(queue, packet, stop.is_set)
                print(json.dumps(dict(choices=["alert_triage", registry[other[0][0]]],
                                      issue="alert_triage", lead=lead, basis=basis)), flush=True)
                grades.append(lead == "alert_triage" and basis == "local model priority")
            # All specialists report a finding, with two opposite input orders.
            for group in (order, order[::-1]):
                packet = projection(group, {names[0] for names, _, _ in group})
                lead, basis = routing.review_decision(queue, packet, stop.is_set)
                print(json.dumps(dict(choices="all reporting", issue="alert_triage", lead=lead, basis=basis)), flush=True)
                grades.append(lead == "alert_triage" and basis == "local model priority")
            # Same two skills in each direction. Swap the fresh concern and stale lead.
            pair = [item for item in order if registry[item[0][0]] in {"threat_hunting", "threat_intelligence"}]
            for target in ("threat_hunting", "threat_intelligence"):
                statuses = ({"threat_hunting": "reported_unauthorized_activity", "threat_intelligence": "expired_assertion"}
                            if target == "threat_hunting" else
                            {"threat_hunting": "stale_observation", "threat_intelligence": "unauthorized_source_assertion"})
                items = [(names, field, statuses[registry[names[0]]]) for names, field, _ in pair]
                packet = projection(items, {names[0] for names, _, _ in items})
                lead, basis = routing.review_decision(queue, packet, stop.is_set)
                print(json.dumps(dict(choices=packet["options"], issue=target, lead=lead, basis=basis)), flush=True)
                grades.append(lead == target and basis == "local model priority")
        finally:
            stop.set()
            worker.join()
        assert all(grades)


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(strict=True))
