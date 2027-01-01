"""Sealed first attempts with isolated local reviewers and held-out answer keys."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from gabriel.identity import evidence_checks
from . import context_trial as trial, consensus_review, exercise_review, safety_review
from .blind_series import fingerprint, freeze, load, score

WAVES = (64, 65)
ROOT = trial.DIRECTORY
AUTHORS = ("delta", "sparrow", "oak")
PAIR = f"{WAVES[0]}-{WAVES[-1]}"


def seal(image):
    version = trial.seal(image)
    for source in (__file__, consensus_review.__file__, exercise_review.__file__,
                   safety_review.__file__, evidence_checks.__file__):
        version["files"][Path(source).name] = fingerprint(Path(source))
    return version


def lessons():
    guidance = trial.base.room.GUIDANCE
    return {role: guidance.get(role, trial.semantic_review.VERIFICATION.get(role, ""))+" "+lesson
            for role, lesson in {**trial.base.legitimate_activity.LESSONS, **evidence_checks.CHECKS}.items()}


def run(image, model):
    version = seal(image)
    for wave in WAVES:
        manifest = freeze(ROOT, [w+str(wave) for w in AUTHORS], model)
        trial.write(f"trial{wave}-manifest.json", dict(manifest, runtime=version))
    with TemporaryDirectory() as root, trial.NativeTeam(image, model, root) as team, (
            ROOT/f"supervised{PAIR}.jsonl").open("x") as stream:
        def record(row):
            stream.write(json.dumps(row)+"\n")
            stream.flush()

        def investigate(m, rows, gaps):
            normalized = trial.base.calibrated_exam.normalize(rows)
            def route(team, pred):
                return consensus_review.route(team, pred, normalized)
            with patch.object(trial.semantic_review, "route", route), patch.object(
                    trial.normal_review, "resolve", safety_review.resolve):
                return trial.base.investigate(m, rows, gaps, record)

        with patch.object(trial.guarded_exam, "investigate", investigate):
            trial.steady_exam.run(ROOT, trial.Reviewer(model, team), WAVES)
        trial.write(f"supervised{PAIR}.counts.json", team.completed)
    if version != seal(image):
        raise ValueError("Changed runtime")
    for wave in WAVES:
        trial.write(f"trial{wave}-scores.json", score(ROOT, load(ROOT/f"trial{wave}-manifest.json"), model))
    trial.write(f"recovery{PAIR}.json", dict(team=trial.evaluate(model, WAVES),
                                             transport=trial.service(ROOT, WAVES)))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    args = parser.parse_args()
    weights = Path(__file__).with_name("candidate62.json")
    if fingerprint(weights) != load(ROOT/"fit62.json")["weights"]:
        raise ValueError("Changed classifier")
    with patch.object(trial.semantic_review, "FILE", weights), patch.dict(trial.base.room.GUIDANCE, lessons()):
        run(args.image, args.model)
