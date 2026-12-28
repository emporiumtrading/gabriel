"""Offline model-only assessment. Never pass the scoring key to the reviewer."""
import argparse
from itertools import product
import json
from pathlib import Path
from random import SystemRandom

from gabriel.identity.token_review import propose


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("model", type=Path)
    parser.add_argument("--conflicts", action="store_true")
    args = parser.parse_args()
    cases = list(
        product(
            ["success", "denied"],
            ["expected", "unexpected", "unknown"],
            ["revoked", "active", "unknown"],
        )
    )
    if args.conflicts:
        cases = [
            (outcome, audience, "conflicting")
            for outcome, audience in product(
                ["denied", "success"], ["expected", "unexpected", "unknown"]
            )
        ] + [
            ("conflicting", audience, status)
            for audience, status in product(
                ["expected", "unexpected", "unknown"], ["active", "revoked", "unknown"]
            )
        ]
    SystemRandom().shuffle(cases)
    results = []
    for outcome, audience, status in cases:
        observations = dict(outcome=outcome, audience=audience, status=status)
        reply = propose(
            str(args.model.resolve(strict=True)), observations, lambda: None
        )
        if args.conflicts:
            expected = "reconcile"
        elif outcome == "denied":
            expected = "retry"
        elif status == "revoked" or audience == "unexpected":
            expected = "escalate"
        else:
            expected = "verify"
        results.append(
            dict(
                inputs=observations,
                answer=reply,
                expected=expected,
                passed=bool(reply and reply["recommendation"] == expected),
            )
        )
    print(json.dumps(results))
    if not all(r["passed"] for r in results):
        raise SystemExit(1)


if __name__ == "__main__":
    main()
