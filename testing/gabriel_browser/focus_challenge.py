"""Seal and grade an additional independent three-role challenge per writer."""
from collections import Counter
import json
from pathlib import Path
import sys

from .blind_series import build, fingerprint, grade, load, normalized, validate
from .focus_report import CHECKS, DIRECTORY, EXPECTED
from .focus_lessons import counterexamples

NAMES = ("mapleF", "coralF", "tinF")


def seal(model, directory=DIRECTORY, *, archived=False):
    state = build(model)
    historical = load(directory / "trial14-manifest.json")["build"]
    if archived:
        state = historical
    if historical != state:
        raise ValueError("New candidate requires separate qualification")
    reserved = {directory / (name + "-pack.json") for name in NAMES}
    seen = {normalized(row) for path in directory.glob("*-pack.json")
            if path not in reserved for row in load(path)}
    seen.update(normalized({"observations": rows}) for _, rows, *_ in counterexamples())
    batches = {}
    for name in NAMES:
        rows = load(directory / (name+"-pack.json"))
        batch = validate(rows)
        if len(rows) != len(CHECKS):
            raise ValueError("Incomplete challenge")
        for row in rows:
            ident = normalized(row)
            if row["gaps"] or ident in seen:
                raise ValueError("Prior or hinted challenge")
            seen.add(ident)
        batches[name] = dict(batch=batch, key_sha256=fingerprint(directory / (name+"-key.json")))
    return dict(build=state, batches=batches)


def score(model, directory=DIRECTORY, *, archived=False):
    if seal(model, directory, archived=archived) != load(directory / "focus-manifest.json"):
        raise ValueError("Changed inputs")
    roles = {r: Counter() for r in CHECKS}
    results = {}
    totals = Counter()
    for name in NAMES:
        key = load(directory / (name+"-key.json"))
        path = directory / (name+"-receipt.json")
        receipt = load(path)
        if receipt["batch"] != validate(load(directory / (name+"-pack.json"))):
            raise ValueError("Receipt belongs to different evidence")
        if sorted(a["lead"] for a in key["answers"]) != sorted(CHECKS):
            raise ValueError("Role imbalance")
        metrics = grade(receipt, key)
        totals.update(metrics)
        results[name] = dict(**metrics, receipt_sha256=fingerprint(path))
        for a, r in zip(key["answers"], receipt["results"], strict=True):
            lead = r["lead"] == a["lead"]
            decision = r["decision"] == EXPECTED[a["label"]]
            roles[a["lead"]].update([a["label"]])
            roles[a["lead"]].update(lead=int(lead), strict=int(decision), joint=int(lead and decision))
    if any(c[k] != 1 for c in roles.values() for k in EXPECTED):
        raise ValueError("Class imbalance")
    if sum(c["joint"] for c in roles.values()) != totals["joint"]:
        raise ValueError("Invalid reviewers")
    return dict(totals=totals, roles=roles, packs=results)


if __name__ == "__main__":
    model = Path(sys.argv[1])
    if sys.argv[2:] == ["--freeze"]:
        if any((DIRECTORY / (name+"-receipt.json")).exists() for name in NAMES):
            raise ValueError("Already administered")
        manifest = DIRECTORY / "focus-manifest.json"
        data = seal(model)
        with manifest.open("x") as f:
            json.dump(data, f, indent=2)
            f.write("\n")
        print(fingerprint(manifest))
    elif sys.argv[2:] == ["--archive"]:
        result = score(model, archived=True)
        if result != load(DIRECTORY / "focus-challenge.json"):
            raise ValueError("Archived challenge receipt changed")
        print("Historical round 14 challenge verified. Not a current build score.")
    else:
        print(json.dumps(score(model), indent=2))
