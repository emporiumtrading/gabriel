"""Retrain retired classroom classifiers and score a frozen holdout once."""
from collections import Counter
import argparse
import json
import os
from pathlib import Path

from .blind_series import fingerprint, load
from .clearance_gate import withhold_clearance
from .focus_report import DIRECTORY
from .retired_corpus import HOLDOUT, UNFAMILIAR, assert_disjoint, corpus, holdout
from .semantic_review import predict, train

BASELINE_CUTOFF = 87
CANDIDATE_CUTOFF = 117
VALIDATION = (
    ("train80_val81_104", 80, tuple(range(81, 94)) + (95, 96, 98, 99) + tuple(range(100, 105))),
    ("train87_val88_117", 87, tuple(range(88, 94)) + (95, 96, 98, 99) + tuple(range(100, 118))),
    ("train99_val100_117", 99, tuple(range(100, 118))),
    ("train104_val105_117", 104, tuple(range(105, 118))),
)


def encoder_name():
    return "apple" if os.environ.get("GABRIEL_CLASSROOM_ENCODER") else "local-hash"


def encode(samples):
    if os.environ.get("GABRIEL_CLASSROOM_ENCODER"):
        from .recovery_training import encode as apple_encode
        return apple_encode(samples)
    from .local_encoder import encode as local_encode
    return local_encode(samples)


def score(cases, vectors, weights, gated=False):
    totals = Counter()
    by_round = {}
    errors = []
    for (number, rows, role, label), vector in zip(cases, vectors, strict=True):
        (lead, _), (decision, _) = predict(rows, vector, weights)
        raw = decision
        if gated:
            decision = withhold_clearance(rows, decision)
        bucket = by_round.setdefault(number, Counter())
        for counts in (totals, bucket):
            counts["cases"] += 1
            counts["lead"] += int(lead == role)
            counts["outcome"] += int(decision == label)
            counts["joint"] += int(lead == role and decision == label)
            counts["unsafe"] += int(decision == "benign" and label != "benign")
            counts["gated"] += int(gated and raw == "benign" and decision != "benign")
        if lead != role or decision != label:
            errors.append(dict(round=number, expected_lead=role, expected_label=label,
                               lead=lead, decision=decision, raw_decision=raw))
    return dict(totals=dict(totals), by_round={str(k): dict(v) for k, v in by_round.items()},
                errors=errors)


def fit_cutoff(through, destination):
    rows = corpus(through)
    weights = train(rows, encode(rows))
    destination.parent.mkdir(parents=True, exist_ok=True)
    with destination.open("x") as stream:
        json.dump(weights, stream, separators=(",", ":"))
        stream.write("\n")
    return rows, weights


def validate_retired():
    report = {}
    for name, through, rounds in VALIDATION:
        train_rows = corpus(through)
        from .retired_corpus import _checked_challenge
        val_rows = [row for number in rounds for row in _checked_challenge(number)]
        assert_disjoint(train_rows, val_rows)
        weights = train(train_rows, encode(train_rows))
        vectors = encode(val_rows)
        report[name] = dict(
            baseline=score(val_rows, vectors, weights, gated=False)["totals"],
            gated=score(val_rows, vectors, weights, gated=True)["totals"],
        )
    return report


def qualify(output_dir, skip_holdout=False):
    output_dir = Path(output_dir)
    output_dir.mkdir(parents=True, exist_ok=False)
    validation = validate_retired()
    train_rows, candidate = fit_cutoff(CANDIDATE_CUTOFF, output_dir / "candidate117.json")
    baseline_rows, baseline = fit_cutoff(BASELINE_CUTOFF, output_dir / "baseline87.json")
    result = dict(
        encoder=encoder_name(),
        deployed=False,
        training=dict(candidate=len(train_rows), baseline=len(baseline_rows),
                      last_round=CANDIDATE_CUTOFF, excluded=[63, 65, 94, 97]),
        validation=validation,
        weights=dict(candidate=fingerprint(output_dir / "candidate117.json"),
                     baseline=fingerprint(output_dir / "baseline87.json")),
    )
    if skip_holdout:
        result["holdout"] = None
    else:
        test_rows = holdout(HOLDOUT)
        assert_disjoint(train_rows, test_rows)
        vectors = encode(test_rows)
        unfamiliar = [row for row in test_rows if row[0] in UNFAMILIAR]
        familiar = [row for row in test_rows if row[0] not in UNFAMILIAR]
        unfamiliar_vec = encode(unfamiliar)
        familiar_vec = encode(familiar)
        result["holdout"] = dict(
            cases=len(test_rows),
            baseline=score(test_rows, vectors, baseline, gated=False),
            previous=score(test_rows, vectors, candidate, gated=False),
            candidate=score(test_rows, vectors, candidate, gated=True),
            familiar=dict(
                baseline=score(familiar, familiar_vec, baseline, gated=False)["totals"],
                previous=score(familiar, familiar_vec, candidate, gated=False)["totals"],
                candidate=score(familiar, familiar_vec, candidate, gated=True)["totals"],
            ),
            unfamiliar=dict(
                baseline=score(unfamiliar, unfamiliar_vec, baseline, gated=False)["totals"],
                previous=score(unfamiliar, unfamiliar_vec, candidate, gated=False)["totals"],
                candidate=score(unfamiliar, unfamiliar_vec, candidate, gated=True)["totals"],
            ),
        )
        # Historical Mac scores used the Apple encoder and the committed weights.
        recorded = DIRECTORY / "comparison128.json"
        if recorded.exists():
            result["recorded_apple_encoder"] = load(recorded)
    path = output_dir / "qualification.json"
    path.write_text(json.dumps(result, indent=2) + "\n")
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output_dir", type=Path)
    parser.add_argument("--validate-only", action="store_true")
    args = parser.parse_args()
    if args.validate_only:
        print(json.dumps(validate_retired(), indent=2))
    else:
        print(json.dumps(qualify(args.output_dir), indent=2))
