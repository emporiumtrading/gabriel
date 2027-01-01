"""Train only on previously scored, verified offline exercises."""
import json
import sys
from pathlib import Path
from . import clock_fit, continued_fit, platform_fit, semantic_review
from .blind_series import fingerprint, load
from .focus_report import DIRECTORY
from .recovery_training import compare, encode

NEW = Path(__file__).with_name("candidate115.json")
MANIFEST = DIRECTORY / "fit115.json"


def corpus(model, image):
    previous = clock_fit.corpus(model, image)
    if clock_fit.receipt(previous) != load(clock_fit.MANIFEST):
        raise ValueError("Existing classifier or source records changed")
    rows = continued_fit.extend(previous, platform_fit.cohort(range(105,116)))
    if len(rows) != 3205:
        raise ValueError("Unexpected training population")
    return rows


def receipt(rows):
    data = continued_fit.provenance(115, rows, NEW)
    data.update(trainer=fingerprint(Path(__file__)), excluded=[63,65,94,97])
    return data


def fit(rows):
    weights = semantic_review.train(rows, encode(rows))
    with NEW.open("x") as stream:
        json.dump(weights, stream, separators=(",", ":"))
    result = receipt(rows)
    with MANIFEST.open("x") as stream:
        print(json.dumps(result, indent=2), file=stream)
    return result


def evaluate(rows):
    if receipt(rows) != load(MANIFEST):
        raise ValueError("Candidate changed")
    unseen = list(platform_fit.cohort(range(116,119)))
    continued_fit.extend(rows, unseen)
    vectors = encode(unseen)
    return {file.stem:compare(unseen,vectors,load(file))
            for file in (clock_fit.closed_fit.OLD, clock_fit.NEW, NEW)}


if __name__ == "__main__":
    method = {"fit":fit, "evaluate":evaluate}[sys.argv[1]]
    print(json.dumps(method(corpus(Path(sys.argv[2]), sys.argv[3])), indent=2))
