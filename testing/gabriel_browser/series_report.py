"""Recheck stored attempt files and aggregate distinct roles and disposition errors."""
from collections import Counter
import json
from pathlib import Path
from .blind_series import BASE, CHARTERS, fingerprint, grade, load, normalized, validate


def summarize(directory, sets):
    seen, roles, labels = set(), Counter(), Counter()
    summary, errors = Counter(), []
    versions = set()
    for group in sets:
        manifest = load(directory / f"{group}-manifest.json")
        versions.add(tuple(sorted(manifest["build"].items())))
        stored = load(directory / f"{group}-scores.json")
        for name, seal in manifest["batches"].items():
            path = directory / f"{name}-receipt.json"
            keypath = directory / f"{name}-key.json"
            rows = load(directory / f"{name}-pack.json")
            receipt, key = load(path), load(keypath)
            if (validate(rows) != seal["batch"] or receipt["batch"] != seal["batch"]
                    or fingerprint(keypath) != seal["key_sha256"]
                    or sorted(a["lead"] for a in key["answers"]) != sorted(CHARTERS)):
                raise ValueError(f"Evidence or answer key mismatch in {name}")
            counts = grade(receipt, key)
            if dict(**counts, receipt_sha256=fingerprint(path)) != stored[name]:
                raise ValueError(f"Recorded result mismatch in {name}")
            summary.update(counts)
            for i, (row, expected, actual) in enumerate(zip(rows, key["answers"], receipt["results"], strict=True)):
                signature = normalized(row)
                if signature in seen:
                    raise ValueError("Repeated observations")
                seen.add(signature)
                role = expected["lead"]
                target = {"benign": "benign", "gap": "abstain", "attack": "escalate"}[expected["label"]]
                labels[f'{target} -> {actual["decision"]}'] += 1
                if role == actual["lead"] and target == actual["decision"] and role != actual["peer"] and actual["peer"] in CHARTERS:
                    roles[role] += 1
                else:
                    errors.append(dict(pack=name, position=i, expected=role, assigned=actual["lead"],
                                       target=target, decision=actual["decision"]))
    if len(versions) != 1 or len(errors) + summary["joint"] != summary["cases"]:
        raise ValueError("Mixed reviewer versions or incomplete accounting")
    return dict(totals=dict(summary), joint_by_role={r: roles[r] for r in sorted(CHARTERS)},
                outcomes=dict(labels), errors=errors)


if __name__ == "__main__":
    import sys
    print(json.dumps(summarize(BASE / "exams/independent", sys.argv[1:]), indent=2))
