"""Diagnostic only. New leads require new model votes in fresh assessments."""
import json
from collections import Counter

from gabriel.identity.ownership import prefer
from . import followup_audit as audit
from .focus_report import DIRECTORY
from .blind_series import load


def check(numbers, choose=prefer):
    totals = Counter()
    for number in numbers:
        audit.check(number)
        name = f"challenge{number}"
        evidence = load(DIRECTORY/f"{name}-pack.json")
        key = load(DIRECTORY/f"{name}-key.json")["answers"]
        trace = (DIRECTORY/f"{name}-trace.jsonl").read_text().splitlines()
        for row, answer, line in zip(evidence, key, trace, strict=True):
            item = json.loads(line)
            base = audit.exam.trial.base
            rows = base.calibrated_exam.normalize(row["observations"])
            lead = item["lead"]
            suggested, _ = choose((lead, item["peer"]), rows)
            correct = lead == answer["lead"]
            totals.update(cases=1, original_lead=int(correct),
                          proposed_lead=int(suggested == answer["lead"]),
                          routing_regressions=int(correct and suggested != lead))
    return dict(practice_only=True, **totals)


if __name__ == "__main__":
    print(json.dumps(check((66,67,68,69)), indent=2))
