"""Fit only retired cohorts through 80. Later assessments remain independent."""
from pathlib import Path
import json
import sys
from . import ownership_fit, continued_fit, semantic_review, followup_audit
from .blind_series import fingerprint, load
from .focus_report import DIRECTORY
from .recovery_training import encode


def cohort(numbers):
    for n in numbers:
        pack = f"challenge{n}"
        check = followup_audit.check(n)
        if check["totals"]["cases"] != 13 or check["totals"]["incomplete"]:
            raise ValueError("Incomplete pack")
        rows = load(DIRECTORY/f"{pack}-pack.json")
        keys = load(DIRECTORY/f"{pack}-key.json")["answers"]
        for row, key in zip(rows, keys, strict=True):
            yield n, followup_audit.exam.trial.base.calibrated_exam.normalize(row["observations"]), key["lead"], key["label"]


def training(model, image):
    data = ownership_fit.records(model, image)
    previous = Path(__file__).with_name("candidate69.json")
    prior = continued_fit.provenance(69, data, previous)
    prior.update(trainer=fingerprint(Path(ownership_fit.__file__)), excluded=[63,65])
    if prior != load(DIRECTORY/"fit69.json"):
        raise ValueError("Unexpected baseline")
    result = continued_fit.extend(data, cohort(range(70,81)))
    if len(result) != 2776:
        raise ValueError("Unexpected population")
    return result


def fit(model, image, destination):
    data = training(model, image)
    candidate = semantic_review.train(data, encode(data))
    with destination.open("x") as stream:
        json.dump(candidate, stream, separators=(",",":"))
        stream.write("\n")
    receipt = continued_fit.provenance(80, data, destination)
    receipt.update(trainer=fingerprint(Path(__file__)), excluded=[63,65])
    return receipt


if __name__ == "__main__":
    print(json.dumps(fit(Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])), indent=2))
