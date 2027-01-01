"""Fit the next offline classifier using only previously completed investigations."""
import json
import sys
from pathlib import Path
from . import corroboration_fit as base
from .blind_series import fingerprint, load
from .focus_report import DIRECTORY

NEW = Path(__file__).with_name("candidate117.json")
MANIFEST = DIRECTORY / "fit117.json"


def training_rows(model, image):
    baseline = base.corpus(model, image)
    if base.receipt(baseline) != load(base.MANIFEST):
        raise ValueError("Training baseline changed")
    return base.continued_fit.extend(baseline, base.platform_fit.cohort([116, 117]))


def manifest(rows):
    result = base.continued_fit.provenance(117, rows, NEW)
    result.update(trainer=fingerprint(Path(__file__)), excluded=[63, 65, 94, 97])
    return result


def fit(rows):
    if len(rows) != 3231:
        raise ValueError("Training cohort size changed")
    weights = base.semantic_review.train(rows, base.encode(rows))
    with NEW.open("x") as stream:
        json.dump(weights, stream, separators=(",", ":"))
    with MANIFEST.open("x") as stream:
        print(json.dumps(manifest(rows), indent=2), file=stream)


def compare(rows, numbers):
    if manifest(rows) != load(MANIFEST):
        raise ValueError("Candidate changed")
    cases = list(base.platform_fit.cohort(numbers))
    base.continued_fit.extend(rows, cases)
    vectors = base.encode(cases)
    return {p.stem: base.compare(cases, vectors, load(p))
            for p in (base.clock_fit.closed_fit.OLD, base.NEW, NEW)}


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("fit", "compare"))
    parser.add_argument("model", type=Path)
    parser.add_argument("image")
    parser.add_argument("rounds", nargs="*", type=int)
    args = parser.parse_args()
    rows = training_rows(args.model, args.image)
    if args.action == "fit":
        fit(rows)
    else:
        if not args.rounds or any(n < 119 for n in args.rounds):
            parser.error("Supply completed holdout round numbers starting at 119")
        print(json.dumps(compare(rows, args.rounds), indent=2))
