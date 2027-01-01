"""Train local routing and classification only on verified, retired packs through 99."""
import json
import sys
from pathlib import Path

from . import continued_fit, platform_fit, transfer_fit, semantic_review
from .blind_series import fingerprint, load
from .focus_report import DIRECTORY
from .recovery_training import compare, encode

CLOSED = (*range(88, 94), 95, 96, 98, 99)
OLD = Path(__file__).with_name("candidate87.json")
NEW = OLD.with_name("candidate99.json")


def records(model, image):
    baseline = continued_fit.extend(platform_fit.training(model, image),
                                    platform_fit.cohort(range(81, 88)))
    receipt = continued_fit.provenance(87, baseline, OLD)
    receipt.update(trainer=fingerprint(Path(transfer_fit.__file__)), excluded=[63, 65])
    if receipt != load(DIRECTORY / "fit87.json"):
        raise ValueError("Unverified previous corpus")
    data = continued_fit.extend(baseline, platform_fit.cohort(CLOSED))
    if len(data) != 2997:
        raise ValueError("Incomplete corpus")
    return data


def fit(data):
    candidate = semantic_review.train(data, encode(data))
    with NEW.open("x") as stream:
        json.dump(candidate, stream, separators=(",", ":"))
    receipt = continued_fit.provenance(99, data, NEW)
    receipt.update(trainer=fingerprint(Path(__file__)), excluded=[63, 65, 94, 97])
    with (DIRECTORY / "fit99.json").open("x") as stream:
        print(json.dumps(receipt, indent=2), file=stream)
    return receipt


def evaluate(data):
    receipt = continued_fit.provenance(99, data, NEW)
    receipt.update(trainer=fingerprint(Path(__file__)), excluded=[63, 65, 94, 97])
    if receipt != load(DIRECTORY / "fit99.json"):
        raise ValueError("Candidate changed")
    unseen = list(platform_fit.cohort(range(100, 103)))
    continued_fit.extend(data, unseen)
    vectors = encode(unseen)
    return {p.stem: compare(unseen, vectors, load(p)) for p in (OLD, NEW)}


if __name__ == "__main__":
    method = {"fit": fit, "evaluate": evaluate}[sys.argv[1]]
    print(json.dumps(method(records(Path(sys.argv[2]), sys.argv[3])), indent=2))
