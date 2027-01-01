"""Compare new timeline questions through the offline routing queue."""
import json
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread

from testing.gabriel_browser.skill_followup_mac import Probe, trial
from testing.gabriel_browser.skill_timeline_probe import cat, evaluate, follow, pair, routing


def compare(queue, cancelled):
    for i, (metric, alert) in enumerate(zip(cat.TELEMETRY_SKILLS, cat.ALERT_SKILLS)):
        sources, roles = [], {}
        for name in (metric, alert):
            samples = pair(name)
            if name == alert and i % 2:
                samples.pop()
            roles.update(evaluate(name, samples))
            sources.extend(samples)
        checks = follow.open_checks(sources, roles)
        report = dict(sources=sources, specialist_followups=checks)
        packet = dict(options=sorted(roles), prior=[], last=[], gaps=[], conflict=False)
        assert follow.resume(packet, report, "one", sources[-1]["evidence"])
        assert "check_backfill" in packet["role_signals"]["telemetry_health"]
        assert ("check_disposition" in packet["role_signals"]["alert_triage"]) == (i % 2 == 0)
        assert all(s["evidence"] not in json.dumps(packet) for s in sources)
        lead, basis = routing.review_decision(queue, packet, cancelled)
        print(json.dumps(dict(metric=metric, alert=alert, disposition=i % 2 == 0,
                              lead=lead, basis=basis)), flush=True)
        assert lead == "alert_triage" and basis == "local model priority"
        # A resolved-only summary cannot preempt an outstanding telemetry question.
        telemetry = sources[:2]
        resolved = pair(alert)[1:]
        roles.update(evaluate(alert, resolved))
        report = dict(sources=telemetry + resolved,
                      specialist_followups=follow.open_checks(telemetry + resolved, roles))
        packet = dict(options=sorted(roles), prior=[], last=[], gaps=[], conflict=False)
        assert follow.resume(packet, report, "one", resolved[0]["evidence"])
        assert routing.review_decision(queue, packet, cancelled) == ("telemetry_health", "registered owner")


if __name__ == "__main__":
    with TemporaryDirectory() as queue:
        stop = Event()
        worker = Thread(target=routing.serve, args=(Path(queue), Probe(Path(sys.argv[1]).resolve(strict=True)), stop))
        worker.start()
        try:
            compare(queue, stop.is_set)
            trial(queue, stop.is_set)
        finally:
            stop.set()
            worker.join()
