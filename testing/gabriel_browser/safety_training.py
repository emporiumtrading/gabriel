"""Retire only audited results into a new, inactive offline classifier."""
import argparse
from collections import Counter
import json
from pathlib import Path

from . import continued_fit, retired_classifier, safety_exam
from .blind_series import fingerprint, load
from .focus_report import DIRECTORY
from .semantic_review import encoder, train
from .recovery_training import encode


def eligible(audit, digest):
    return (audit["trace"] == digest
            and audit["totals"]["cases"] == 78 and audit["totals"]["incomplete"] == 0
            and audit["transport"]["packs"] == 6
            and audit["transport"]["requests"] == 312
            and audit["transport"]["missing_replies"] == 0)


def retire(model, image):
    from .supervisor_replay import replay
    pair = safety_exam.PAIR
    audit = load(DIRECTORY/f"audit{pair}.json")
    if not eligible(audit, fingerprint(DIRECTORY/f"supervised{pair}.jsonl")):
        raise ValueError("Unverified assessment")
    if audit != json.loads(json.dumps(replay(model, image, False, safety=True))):
        raise ValueError("Audit changed")
    previous = continued_fit.training_data(62)
    baseline = Path(__file__).with_name("candidate62.json")
    if continued_fit.provenance(62, previous, baseline) != load(DIRECTORY/"fit62.json"):
        raise ValueError("Training baseline changed")
    fresh = [row for wave in safety_exam.WAVES for row in retired_classifier.completed(wave)]
    population = continued_fit.extend(previous, fresh)
    counts = Counter(role for _, _, role, _ in fresh)
    if len(counts) != 13 or set(counts.values()) != {6}:
        raise ValueError("Incomplete role coverage")
    return population


def fit(model, image, destination):
    population = retire(model, image)
    weights = train(population, encode(population))
    with destination.open("x") as stream:
        json.dump(weights, stream, separators=(",", ":"))
        stream.write("\n")
    return dict(count=len(population), weights=fingerprint(destination),
                encoder=fingerprint(encoder()), trainer=fingerprint(Path(__file__)),
                previous=fingerprint(DIRECTORY/"fit62.json"),
                audit=fingerprint(DIRECTORY/f"audit{safety_exam.PAIR}.json"),
                added=list(safety_exam.WAVES), excluded=[63], deployed=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("model", type=Path)
    parser.add_argument("image")
    parser.add_argument("destination", type=Path)
    args = parser.parse_args()
    print(json.dumps(fit(args.model, args.image, args.destination), indent=2))


def fit_completed_round(model, image, destination):
    """Train only on the first full round. Never include an interrupted pack."""
    from unittest.mock import patch
    from . import partial_review
    from .blind_series import score
    from .focus_report import EXPECTED
    root = DIRECTORY
    wave = safety_exam.WAVES[0]
    diagnostic = partial_review.diagnose(model, image)
    baseline = Path(__file__).with_name("candidate62.json")
    old = continued_fit.training_data(62)
    if continued_fit.provenance(62, old, baseline) != load(root/"fit62.json"):
        raise ValueError("Baseline changed")
    with patch.object(safety_exam.trial.semantic_review, "FILE", baseline):
        attempts, journals = partial_review.collect(root, model, image)
        receipts = score(root, load(root/f"trial{wave}-manifest.json"), model)
    if (journals != diagnostic["journals"] or len(receipts) != 3
            or any(r["cases"] != 13 or r["incomplete"] for r in receipts.values())):
        raise ValueError("First round incomplete or changed")
    new = [(wave, rows, key["lead"], key["label"])
           for name, rows, key, _, _ in attempts[:39] if name in receipts]
    if Counter((r, y) for _, _, r, y in new) != Counter(
            (role, label) for role in diagnostic["roles"] for label in EXPECTED):
        raise ValueError("Role coverage changed")
    data = continued_fit.extend(old, new)
    weights = train(data, encode(data))
    with destination.open("x") as stream:
        json.dump(weights, stream, separators=(",", ":"))
        stream.write("\n")
    return dict(count=len(data), weights=fingerprint(destination), classifier_only=True,
                encoder=fingerprint(encoder()), trainer=fingerprint(Path(__file__)),
                previous=fingerprint(root/"fit62.json"), receipts=receipts,
                added=[wave], excluded=[63,65], deployed=False)
