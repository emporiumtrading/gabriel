"""Chronological offline training. No assessment rows enter the fit."""
from pathlib import Path
import json
import sys

from . import closed_fit, continued_fit, platform_fit, semantic_review
from .blind_series import fingerprint, load
from .focus_report import DIRECTORY
from .recovery_training import compare, encode

NEW = Path(__file__).with_name("candidate104.json")
MANIFEST = DIRECTORY / "fit104.json"


def corpus(model, image):
    original = closed_fit.records(model, image)
    baseline = continued_fit.provenance(99, original, closed_fit.NEW)
    baseline.update(trainer=fingerprint(Path(closed_fit.__file__)), excluded=[63, 65, 94, 97])
    if load(DIRECTORY / "fit99.json") != baseline:
        raise ValueError("Baseline changed")
    rows = continued_fit.extend(original, platform_fit.cohort(range(100, 105)))
    if len(rows) != 3062:
        raise ValueError("Incomplete corpus")
    return rows


def receipt(rows):
    metadata = continued_fit.provenance(104, rows, NEW)
    metadata.update(trainer=fingerprint(Path(__file__)), excluded=[63, 65, 94, 97])
    return metadata


def fit(rows):
    weights = semantic_review.train(rows, encode(rows))
    with NEW.open("x") as stream:
        json.dump(weights, stream, separators=(",", ":"))
    result = receipt(rows)
    with MANIFEST.open("x") as stream:
        print(json.dumps(result, indent=2), file=stream)
    return result


def compare_frozen(rows):
    if receipt(rows) != load(MANIFEST):
        raise ValueError("Candidate changed")
    samples = list(platform_fit.cohort(range(105, 108)))
    continued_fit.extend(rows, samples)
    vectors = encode(samples)
    return {file.stem: compare(samples, vectors, load(file))
            for file in (closed_fit.OLD, closed_fit.NEW, NEW)}


if __name__ == "__main__":
    method = {"fit": fit, "evaluate": compare_frozen}[sys.argv[1]]
    print(json.dumps(method(corpus(Path(sys.argv[2]), sys.argv[3])), indent=2))
