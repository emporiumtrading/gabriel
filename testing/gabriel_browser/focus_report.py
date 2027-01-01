"""Recompute decision and delegation errors separately for the priority roles."""
from collections import Counter
from pathlib import Path
import json

from .blind_series import BASE, CHARTERS, build, load, normalized
from .consistency import audit
from .focus_lessons import counterexamples

CHECKS = ("identity_access", "telemetry_health", "detection_engineering")
PRIORITY = ("detection_engineering", "incident_scoping")
from .series_report import summarize

DIRECTORY = BASE / "exams/independent"
EXPECTED = {"attack": "escalate", "benign": "benign", "gap": "abstain"}


def evaluate(directory, wave):
    name = f"trial{wave}"
    targets = PRIORITY if wave >= 17 else CHECKS
    summary = summarize(directory, [name])
    manifest = load(directory / (name + "-manifest.json"))
    by_role = {role: Counter() for role in CHARTERS}
    pairs = {normalized({"observations": rows}) for _, rows, *_ in counterexamples()}
    matrix = {k: Counter() for k in EXPECTED}
    for pack in manifest["batches"]:
        rows, key, receipt = [load(directory / f"{pack}-{suffix}.json")
                              for suffix in ("pack", "key", "receipt")]
        for row, answer, result in zip(rows, key["answers"], receipt["results"], strict=True):
            if normalized(row) in pairs:
                raise ValueError("Duplicate or teaching example")
            pairs.add(normalized(row))
            if row["gaps"]:
                raise ValueError("Structured gap hint in blind exercise")
            role, label = answer["lead"], answer["label"]
            choice = result["decision"] or "incomplete"
            assigned = role == result["lead"]
            right = choice == EXPECTED[label] and result["peer"] in CHARTERS and result["peer"] != result["lead"]
            matrix[label][choice] += 1
            by_role[role].update([label, "cases"])
            by_role[role].update(lead=int(assigned), strict=int(right), joint=int(assigned and right))
    for role, counts in by_role.items():
        if counts["cases"] != 3 or counts["joint"] != summary["joint_by_role"][role]:
            raise ValueError("Inconsistent coverage")
        if wave >= 12 and role in targets and any(counts[k] != 1 for k in EXPECTED):
            raise ValueError("Unbalanced priority class mix")
    if any(sum(c.values()) != 13 for c in matrix.values()):
        raise ValueError("Unbalanced dispositions")
    focus = sum((by_role[r] for r in targets), Counter())
    other = sum((by_role[r] for r in CHARTERS if r not in targets), Counter())
    for k in ("cases", "lead", "strict", "joint"):
        if focus[k]+other[k] != summary["totals"][k]:
            raise ValueError("Unreconciled score")
    return dict(totals=summary["totals"], focus=focus, other=other, roles=by_role, decisions=matrix)


def report(model, last):
    trials = [(1, ["a1", "b1c1"]), (2, ["a2b2c2"]), (3, ["a3b3", "c3"]), (4, ["a4b4", "c4"])]
    trials.extend((n, [f"trial{n}"]) for n in range(5, last + 1))
    audit(DIRECTORY, trials)
    if build(model) != load(DIRECTORY/f"trial{last}-manifest.json")["build"]:
        raise ValueError("Current candidate changed")
    summarize(DIRECTORY, ["trial12", "trial13"])
    if last >= 18:
        summarize(DIRECTORY, ["trial17", "trial18"])
    if last >= 16:
        summarize(DIRECTORY, ["trial15", "trial16"])
    return {n: evaluate(DIRECTORY, n) for n in range(10, last + 1)}


if __name__ == "__main__":
    import sys
    print(json.dumps(report(Path(sys.argv[1]), int(sys.argv[2])), indent=2))
