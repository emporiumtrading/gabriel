"""Train a candidate on closed, audited rounds only. No live evidence."""
from pathlib import Path
import json
import sys
from . import platform_fit, continued_fit, semantic_review
from .blind_series import fingerprint, load
from .focus_report import DIRECTORY
from .recovery_training import encode


def fit(model, image, destination):
    old = platform_fit.training(model, image)
    prior = continued_fit.provenance(80, old, Path(__file__).with_name("candidate80.json"))
    prior.update(trainer=fingerprint(Path(platform_fit.__file__)), excluded=[63, 65])
    if prior != load(DIRECTORY / "fit80.json"):
        raise ValueError("Unexpected baseline")
    data = continued_fit.extend(old, platform_fit.cohort(range(81, 88)))
    if len(data) != 2867:
        raise ValueError("Unexpected training population")
    candidate = semantic_review.train(data, encode(data))
    with destination.open("x") as out:
        json.dump(candidate, out, separators=(",", ":"))
    receipt = continued_fit.provenance(87, data, destination)
    receipt.update(trainer=fingerprint(Path(__file__)), excluded=[63, 65])
    return receipt


if __name__ == "__main__":
    print(json.dumps(fit(Path(sys.argv[1]), sys.argv[2], Path(sys.argv[3])), indent=2))
