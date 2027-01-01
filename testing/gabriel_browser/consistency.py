"""Audit the independent classroom record. Never grant operational authority."""
import json
from .blind_series import BASE, CHARTERS, load, normalized
from .series_report import summarize


def audit(directory, trials):
    seen = set()
    outputs = []
    for wave, groups in trials:
        summary = summarize(directory, groups)
        if summary != load(directory / f"wave{wave}-summary.json"):
            raise ValueError("Published totals changed")
        packs = {}
        for group in groups:
            manifest = load(directory / f"{group}-manifest.json")
            for name in manifest["batches"]:
                for row in load(directory / f"{name}-pack.json"):
                    pair = normalized(row)
                    if pair in seen:
                        raise ValueError("Repeated incident across rounds")
                    seen.add(pair)
                packs[name] = load(directory / f"{group}-scores.json")[name]["joint"]
        if summary["totals"]["cases"] != len(CHARTERS) * len(packs):
            raise ValueError("Incomplete specialist coverage")
        outputs.append(dict(wave=wave, first_attempts=packs,
                            joint_by_role=summary["joint_by_role"],
                            totals=summary["totals"]))
    return outputs


def current_build(model, directory, groups):
    from .blind_series import build
    hashes = build(model)
    if any(load(directory / f"{g}-manifest.json")["build"] != hashes for g in groups):
        raise ValueError("Historical results cannot qualify this build")
    report = summarize(directory, groups)
    # Report gaps for every role. A perfect classroom record still needs external validation.
    count = report["totals"]["cases"] // len(CHARTERS)
    return {"packs": count, "errors_by_role": {
        role: count - n for role, n in report["joint_by_role"].items()
    }, "outcomes": report["outcomes"]}


if __name__ == "__main__":
    import sys
    from pathlib import Path
    root = BASE / "exams/independent"
    trials = [(1, ["a1", "b1c1"]), (2, ["a2b2c2"]), (3, ["a3b3", "c3"]),
              (4, ["a4b4", "c4"]), (5, ["trial5"]), (6, ["trial6"]), (7, ["trial7"]), (8, ["trial8"]),
              (9, ["trial9"]), (10, ["trial10"]), (11, ["trial11"])]
    print(json.dumps(dict(history=audit(root, trials),
                          candidate=current_build(Path(sys.argv[1]), root, [g for _, groups in trials[-2:] for g in groups])),
                     indent=2))
