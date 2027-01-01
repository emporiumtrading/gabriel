"""Retrain specialist classifiers from the reviewed continuous-learning corpus.

This stays offline. It does not update Hermes or foundation-model weights, and
it does not promote a candidate.
"""
import json
from pathlib import Path

from gabriel.identity.continuous_learning import LearningError, LearningLoop
from .offline_qualification import encode, score
from .semantic_review import train


def _records(examples):
    return [
        (0, [tuple(row) for row in example["observations"]], example["lead"], example["disposition"])
        for example in examples
    ]


def retrain(loop, trainer="local-classroom-ridge"):
    def trainer_fn(examples):
        if not examples:
            raise LearningError("reviewed_classifier_examples_required")
        records = _records(examples)
        weights = train(records, encode(records))
        return dict(weights=weights, examples=len(records), encoder="local-or-apple")

    return loop.retrain_classifier(trainer_fn, trainer=trainer)


def holdout_case_ids(holdout_rows):
    # Classroom rows reuse the round or pack number in row[0]; each case still needs a unique id.
    return [f"case-{row[0]}-{index}" for index, row in enumerate(holdout_rows)]


def score_candidate(loop, candidate_id, holdout_rows, production_weights, candidate_weights=None):
    candidate = loop._read(f"candidate:{candidate_id}", loop._candidate_path(candidate_id))
    weights = candidate_weights or candidate["artifact"]["weights"]
    vectors = encode(holdout_rows)
    return dict(
        candidate_scores=_totals(score(holdout_rows, vectors, weights, gated=True)),
        production_scores=_totals(score(holdout_rows, vectors, production_weights, gated=True)),
        case_ids=holdout_case_ids(holdout_rows),
    )


def _totals(report):
    totals = report["totals"]
    return dict(cases=totals["cases"], joint=totals["joint"], unsafe=totals["unsafe"], missing=0)


def write_weights(candidate, destination):
    destination = Path(destination)
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("x") as stream:
        json.dump(candidate["artifact"]["weights"], stream, separators=(",", ":"))
        stream.write("\n")
    return destination
