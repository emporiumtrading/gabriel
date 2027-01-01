"""Offline fit on verified, closed cohorts. Never consume the interrupted round."""
from pathlib import Path
import json
import sys
from unittest.mock import patch

from . import continued_fit, safety_exam, partial_review, followup_audit
from .blind_series import fingerprint, load, score
from .focus_report import DIRECTORY
from .semantic_review import train
from .recovery_training import encode


def records(model, image):
    original = Path(__file__).with_name("candidate62.json")
    old = continued_fit.training_data(62)
    if continued_fit.provenance(62, old, original) != load(DIRECTORY/"fit62.json"):
        raise ValueError("Baseline changed")
    with patch.object(safety_exam.trial.semantic_review, "FILE", original):
        attempts, _ = partial_review.collect(DIRECTORY, model, image)
        scores = score(DIRECTORY, load(DIRECTORY/"trial64-manifest.json"), model)
    if scores != load(DIRECTORY/"fit64.json")["receipts"]:
        raise ValueError("Closed receipts changed")
    prior = [(64, rows, key["lead"], key["label"])
             for name, rows, key, _, _ in attempts[:39] if name in scores]
    baseline = continued_fit.extend(old, prior)
    audit = load(DIRECTORY/"audit66-69.json")
    extra = []
    for n in range(66,70):
        if followup_audit.check(n) != audit[str(n)] or audit[str(n)]["totals"]["incomplete"]:
            raise ValueError("Unverified follow-up")
        rows = load(DIRECTORY/f"challenge{n}-pack.json")
        answers = load(DIRECTORY/f"challenge{n}-key.json")["answers"]
        for row, key in zip(rows, answers, strict=True):
            evidence = safety_exam.trial.base.calibrated_exam.normalize(row["observations"])
            extra.append((n, evidence, key["lead"], key["label"]))
    result = continued_fit.extend(baseline, extra)
    if len(result) != 2633:
        raise ValueError("Unexpected population")
    return result


def fit(model, image, output):
    data = records(model, image)
    candidate = train(data, encode(data))
    with output.open("x") as stream:
        json.dump(candidate, stream, separators=(",", ":"))
        stream.write("\n")
    seal = continued_fit.provenance(69, data, output)
    seal.update(trainer=fingerprint(Path(__file__)), excluded=[63,65])
    return seal


if __name__ == "__main__":
    print(json.dumps(fit(Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])), indent=2))
