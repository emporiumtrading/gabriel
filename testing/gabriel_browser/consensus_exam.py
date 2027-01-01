"""One independent follow-up per specialist. No retries of graded work."""
import argparse
from collections import Counter
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from . import context_trial as trial, consensus_review as candidate
from .blind_series import fingerprint, freeze, load, score
from .review_audit import verify_journal

NAME = "challenge63"
ROOT = trial.DIRECTORY


def seal(image):
    version = trial.seal(image)
    for file in (Path(__file__), Path(candidate.__file__)):
        version["files"][file.name] = fingerprint(file)
    return version


def run(image, model):
    weights = Path(__file__).with_name("candidate62.json")
    if fingerprint(weights) != load(ROOT/"fit62.json")["weights"]:
        raise ValueError("Classifier changed")
    lessons = {role: trial.base.room.GUIDANCE.get(role, trial.semantic_review.VERIFICATION.get(role, ""))+" "+lesson
               for role, lesson in trial.base.legitimate_activity.LESSONS.items()}
    path = ROOT/f"{NAME}-manifest.json"
    with patch.object(trial.semantic_review, "FILE", weights), patch.dict(trial.base.room.GUIDANCE, lessons):
        manifest = dict(freeze(ROOT, [NAME], model), runtime=seal(image))
        trial.write(path.name, manifest)
        stats = dict(requests=0, no_response=0)
        with TemporaryDirectory() as root, trial.NativeTeam(image, model, root) as team, (
                ROOT/f"{NAME}-trace.jsonl").open("x") as stream:
            reviewer = trial.Reviewer(model, team)
            if not trial.steady_exam.wait_ready(reviewer, trial.guarded_exam.ready):
                raise RuntimeError("Unavailable before assessment")
            team.completed.clear()

            def record(entry):
                stream.write(json.dumps(entry)+"\n")
                stream.flush()

            def investigate(m, rows, gaps):
                normalized = trial.base.calibrated_exam.normalize(rows)
                with patch.object(trial.semantic_review, "route", lambda team, pred: candidate.route(team, pred, normalized)), patch.object(
                        trial.normal_review, "resolve", candidate.resolve):
                    return trial.base.investigate(m, rows, gaps, record)

            with patch.object(trial.guarded_exam, "investigate", investigate), trial.steady_exam.single_flight(stats):
                trial.guarded_exam.administer(reviewer, path, NAME)
            trial.write(f"{NAME}-activity.json", dict(stats=stats, counts=team.completed))
        if manifest != load(path) or manifest["runtime"] != seal(image):
            raise ValueError("Changed build")
        totals = score(ROOT, manifest, model)
        receipt = load(ROOT/f"{NAME}-receipt.json")
        verify_journal((ROOT/f"{NAME}-attempt.jsonl").read_text().splitlines(), receipt)
        counts = Counter(supervisor=1)
        for line, row in zip((ROOT/f"{NAME}-trace.jsonl").read_text().splitlines(), receipt["results"], strict=True):
            trace = json.loads(line)
            if (any(trace[k] != row[k] for k in ("decision","lead","peer"))
                    or row["disputed"] != (trace["votes"][0][0] != trace["votes"][1][0])):
                raise ValueError("Unbound decision")
            counts.update([row["lead"], row["peer"], "supervisor", "supervisor"])
        if stats != dict(requests=52, no_response=0) or counts != team.completed:
            raise ValueError("Incomplete team activity")
        trial.write(f"{NAME}-scores.json", totals)
        print(totals)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    args = parser.parse_args()
    run(args.image, args.model)
