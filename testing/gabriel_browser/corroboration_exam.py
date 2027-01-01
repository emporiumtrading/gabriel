"""Evaluate the frozen consensus review without exposing answers to the team."""
import argparse
from pathlib import Path
from unittest.mock import patch

from . import corroboration, final_window_exam, evidence_lessons
from .blind_series import fingerprint, load
from . import integrity_exam as base, safety_exam
from gabriel.identity import ownership


previous = final_window_exam.seal


def seal(image):
    result = previous(image)
    for source in (__file__, corroboration.__file__, corroboration.prior.__file__):
        result["files"][Path(source).name] = fingerprint(Path(source))
    return result


def run(image, model, name):
    weights = Path(__file__).with_name("candidate87.json")
    if fingerprint(weights) != load(base.ROOT/"fit87.json")["weights"]:
        raise ValueError("Unexpected classifier")
    trial = base.trial
    lessons = safety_exam.lessons()
    for role, lesson in ownership.LESSONS.items():
        previous = lessons.get(role, trial.base.room.GUIDANCE.get(role, trial.semantic_review.VERIFICATION.get(role,"")))
        lessons[role] = previous + " " + lesson
    if set(evidence_lessons.LESSONS) != set(trial.base.room.CHARTERS):
        raise ValueError("Incorrect specialist roster")
    for role, coaching in evidence_lessons.LESSONS.items():
        lessons[role] = coaching + " " + lessons.get(role, trial.base.room.GUIDANCE.get(role, trial.semantic_review.VERIFICATION.get(role,"")))
    for role, note in corroboration.LESSONS.items():
        lessons[role] = note + " " + lessons[role]
    with (patch.object(base, "integrity_review", corroboration), patch.object(base, "seal", seal),
          patch.object(trial.semantic_review, "FILE", weights),
          patch.dict(trial.base.room.GUIDANCE, lessons)):
        base.run_sealed(image, model, name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge116","challenge117","challenge118"])
    args = parser.parse_args()
    run(args.image, args.model, args.name)
