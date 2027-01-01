"""Frozen two-source continuity assessment with the previously qualified classifier."""
import argparse
from pathlib import Path
from unittest.mock import patch
from . import continuity_proof, integrity_exam as base, verified_interval_exam as previous
from .blind_series import fingerprint


def seal(image):
    runtime = previous.seal(image)
    for path in (Path(__file__), Path(continuity_proof.__file__), Path(continuity_proof.previous.__file__)):
        runtime["files"][path.name] = fingerprint(path)
    return runtime


def run(image, model, name):
    # Let the previous runner load its lessons and classifier, then install
    # this pack's supervisor and seal for the actual assessment.
    administer = base.run_sealed
    def assess(image, model, name):
        with (patch.object(base, "seal", seal),
              patch.object(base, "integrity_review", continuity_proof),
              patch.dict(base.trial.base.room.GUIDANCE, {
                  k: note + " " + base.trial.base.room.GUIDANCE[k]
                  for k, note in continuity_proof.LESSONS.items() if k in ("alert_triage", "response_remediation")
              })):
            administer(image, model, name)

    with patch.object(base, "run_sealed", assess):
        previous.run(image, model, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=[f"challenge{n}" for n in (126, 127, 128)])
    args = parser.parse_args()
    run(args.image, args.model, args.name)
