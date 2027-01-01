"""Synthetic queue and on-device prompt probe. No Workbench or live records."""
from itertools import combinations
import json
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
from threading import Event, Thread

from gabriel.identity import hermes_dispatch as dispatch

CASES = [
    (["analyze_alert_fatigue"], "reported_unresolved_high_or_critical_count"),
    (["identify_dormant_accounts", "review_mfa_coverage_bypass", "identify_orphaned_accounts"], "enabled_unused_90_day_count"),
    (["analyze_network_sensor_health"], "reported_adverse_state_count"),
    (["analyze_false_negatives"], "reported_false_negative_count"),
    (["analyze_response_dependencies"], "incomplete_check_count"),
]


class Probe:
    def __init__(self, model):
        self.model = model

    def choose(self, options, summary, check):
        check()
        assert all(x.startswith("delegate ") for x in options)
        prompt = ("You are Gabriel, the defensive blue team lead. Coordinate 13 specialists. "
                  "Use only offered checks supported by evidence. Test alternative explanations and flag gaps. "
                  "Recent priorities: . " + summary + " Options: "
                  + "; ".join(f"{i}: {x.replace('_', ' ')}" for i, x in enumerate(options)))
        assert len(prompt.encode()) <= 5000
        answer = subprocess.run([self.model], input=prompt + "\n", capture_output=True, text=True,
                                check=True, timeout=45).stdout.strip()
        check()
        if answer not in {str(i) for i in range(len(options))}:
            raise ValueError("Invalid delegation")
        return int(answer)


def run(model):
    catalog = dispatch.catalog_checks()
    with TemporaryDirectory() as queue:
        stop = Event()
        worker = Thread(target=dispatch.serve, args=(Path(queue), Probe(model), stop))
        worker.start()
        grades = []
        try:
            for left, right in combinations(CASES, 2):
                names = sorted(left[0] + right[0])
                for active, metric in (left, right):
                    checks = {name: [metric] if name == active[0] else [] for name in names}
                    packet = dict(options=sorted({catalog[name] for name in names}), conflict=False,
                                  last=[], prior=[], gaps=[], cited_checks=names, check_signals=checks)
                    lead = dispatch.request(queue, packet, stop.is_set)
                    expected = catalog[active[0]]
                    print(json.dumps(dict(options=packet["options"], issue=expected, lead=lead)), flush=True)
                    grades.append(lead == expected)
        finally:
            stop.set()
            worker.join()
        assert all(grades)


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve(strict=True))
