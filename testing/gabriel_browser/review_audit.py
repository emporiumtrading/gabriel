"""Reconcile first-attempt journals with the sealed classroom assessments."""
from collections import Counter
import json
import sys
from pathlib import Path

from .blind_series import CHARTERS, build, fingerprint, load
from .focus_report import DIRECTORY, EXPECTED
from .series_report import summarize


def verify_journal(lines, receipt):
    results = receipt["results"]
    if len(lines) != 2 * len(results):
        raise ValueError("Missing or extra attempt")
    for index, answer in enumerate(results):
        start, end = lines[2*index:2*index+2]
        if json.loads(start) != {"started": index, "batch": receipt["batch"]}:
            raise ValueError("Unexpected attempt sequence")
        if json.loads(end) != answer:
            raise ValueError("Journal and receipt disagree")


def audit(directory, waves, model):
    groups = [f"trial{n}" for n in waves]
    summary = summarize(directory, groups)
    if len(groups) < 2 or len(set(groups)) != len(groups):
        raise ValueError("Separate assessments required")
    roles = {role: Counter() for role in CHARTERS}
    journals, rounds = {}, {}
    for group in groups:
        manifest = load(directory / (group + "-manifest.json"))
        if manifest["build"] != build(model) or len(manifest["batches"]) != 3:
            raise ValueError("Unexpected reviewer build or pack count")
        rounds[group] = summarize(directory, [group])["totals"]
        for name in manifest["batches"]:
            path = directory / (name + "-attempt.jsonl")
            receipt = load(directory / (name + "-receipt.json"))
            verify_journal(path.read_text().splitlines(), receipt)
            journals[name] = fingerprint(path)
            evidence = load(directory / (name + "-pack.json"))
            key = load(directory / (name + "-key.json"))
            for row, answer, result in zip(evidence, key["answers"], receipt["results"], strict=True):
                if row["gaps"]:
                    raise ValueError("Structured hint supplied")
                role, label = answer["lead"], answer["label"]
                lead, peer, outcome = result["lead"], result["peer"], result["decision"]
                routed = role == lead
                decided = outcome == EXPECTED[label] and peer in CHARTERS and peer != lead
                roles[role].update(cases=1, lead=int(routed), outcome=int(decided),
                                   both=int(routed and decided), disputed=int(bool(result["disputed"])),
                                   unsafe=int(outcome == "benign" and label != "benign"))
    for role, counts in roles.items():
        if counts["cases"] != 3 * len(groups) or counts["both"] != summary["joint_by_role"][role]:
            raise ValueError("Role accounting mismatch")
    return dict(rounds=rounds, totals=summary["totals"], roles=roles,
                outcomes=summary["outcomes"], errors=summary["errors"], journals=journals,
                scope="Two supplied observations per case. Autonomous discovery and final reporting untested.")


if __name__ == "__main__":
    print(json.dumps(audit(DIRECTORY, sys.argv[2:], Path(sys.argv[1])), indent=2))
