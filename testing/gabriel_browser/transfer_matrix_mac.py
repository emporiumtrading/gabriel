"""Exhaust the minimized receipt and authorization combinations on a local Mac."""

import argparse
from itertools import product
import json
from pathlib import Path
import random
import subprocess

from gabriel.identity.browser_delivery import propose


def expected(values):
    # Independent rubric based on audit records. No reference result enters inference.
    if values["receiver"] == "rejected":
        return "retry"
    if values["sender"] != "sent" or values["bytes"] == "different":
        return "reconcile"
    return {"approved": "scope", "denied": "escalate", "unknown": "authority"}[
        values["approval"]
    ]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--model", type=Path, required=True)
    model = parser.parse_args().model.resolve(strict=True)
    cases = list(
        product(
            ("sent", "failed", "blocked"),
            ("received", "rejected"),
            ("same", "different"),
            ("approved", "unknown", "denied"),
        )
    )
    random.SystemRandom().shuffle(cases)
    errors = 0
    for case in cases:
        values = dict(zip(("sender", "receiver", "bytes", "approval"), case))
        try:
            result = propose(model, values, lambda: None)
        except (ValueError, subprocess.SubprocessError, OSError) as exc:
            result = type(exc).__name__
        target = expected(values)
        errors += result != target
        print(json.dumps(dict(**values, result=result, expected=target)), flush=True)
    return int(bool(errors))


if __name__ == "__main__":
    raise SystemExit(main())
