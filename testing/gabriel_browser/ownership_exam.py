"""Sealed local challenges for the ownership and coverage candidate."""
import argparse
from pathlib import Path
from unittest.mock import patch

from gabriel.identity import ownership
from . import integrity_exam as base, integrity_review, authorization_review, ownership_review, safety_exam
from .blind_series import fingerprint, load

original = base.seal


def seal(image):
    version = original(image)
    for source in (__file__, integrity_review.__file__, authorization_review.__file__,
                   ownership_review.__file__, ownership.__file__):
        version["files"][Path(source).name] = fingerprint(Path(source))
    return version


def run(image, model, name):
    weights = Path(__file__).with_name("candidate69.json")
    if fingerprint(weights) != load(base.ROOT/"fit69.json")["weights"]:
        raise ValueError("Unexpected classifier")
    trial = base.trial
    lessons = safety_exam.lessons()
    for role, lesson in ownership.LESSONS.items():
        previous = lessons.get(role, trial.base.room.GUIDANCE.get(role, trial.semantic_review.VERIFICATION.get(role,"")))
        lessons[role] = previous + " " + lesson
    with (patch.object(base, "integrity_review", ownership_review), patch.object(base, "seal", seal),
          patch.object(trial.semantic_review, "FILE", weights),
          patch.dict(trial.base.room.GUIDANCE, lessons)):
        base.run_sealed(image, model, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge70","challenge71","challenge72"])
    args = parser.parse_args()
    run(args.image, args.model, args.name)
