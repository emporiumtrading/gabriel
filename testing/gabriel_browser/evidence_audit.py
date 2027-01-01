"""Review the four roles by disposition, with denominator and overlap checks."""
from collections import Counter
import json
from pathlib import Path
import sys
from .blind_series import load, normalized
from .focus_report import DIRECTORY, EXPECTED
from .evidence_review import GUIDANCE
from .evidence_training import curriculum
from .review_audit import audit


def evaluate(model, waves):
    summary = audit(DIRECTORY, waves, model)
    seen = {normalized({"observations": rows}) for _, rows, *_ in curriculum()}
    # Include earlier held-out assessments when checking a subsequent pair.
    for n in range(31, min(waves)):
        for path in DIRECTORY.glob(f"*{n}-pack.json"):
            seen.update(normalized(row) for row in load(path))
    priority = {}
    for n in waves:
        counts = {role: Counter() for role in GUIDANCE}
        manifest = load(DIRECTORY/f"trial{n}-manifest.json")
        for name in manifest["batches"]:
            rows, key, receipt = [load(DIRECTORY/f"{name}-{suffix}.json")
                                  for suffix in ("pack","key","receipt")]
            for row, expected, entry in zip(rows, key["answers"], receipt["results"], strict=True):
                signature = normalized(row)
                if signature in seen:
                    raise ValueError("Repeated practice or test evidence")
                seen.add(signature)
                role, label = expected["lead"], expected["label"]
                if role not in counts:
                    continue
                correct = (entry["lead"] == role and entry["decision"] == EXPECTED[label]
                           and entry["peer"] != role)
                counts[role].update([label])
                counts[role]["correct_"+label] += int(correct)
                counts[role]["both"] += int(correct)
        for role, cases in counts.items():
            if any(cases[label] != 1 for label in EXPECTED):
                raise ValueError(f"Unbalanced priority set for {role}")
        priority[n] = counts
    summary["balanced_priority"] = priority
    return summary


if __name__ == "__main__":
    print(json.dumps(evaluate(Path(sys.argv[1]), [int(n) for n in sys.argv[2:]]), indent=2))
