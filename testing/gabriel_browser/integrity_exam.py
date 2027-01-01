"""Fresh, independent short assessments of the trained candidate."""
import argparse
from pathlib import Path
from unittest.mock import patch

from . import consensus_exam as base, safety_exam, integrity_review
from .blind_series import fingerprint, load, freeze, score
from .review_audit import verify_journal
from tempfile import TemporaryDirectory
from collections import Counter
import json

ROOT, trial = base.ROOT, base.trial


def seal(image):
    version = safety_exam.seal(image)
    for filename in (base.__file__, integrity_review.__file__, __file__):
        version["files"][Path(filename).name] = fingerprint(Path(filename))
    return version


def run(image, model, name):
    trial = base.trial
    weights = Path(__file__).with_name("candidate64.json")
    if fingerprint(weights) != load(base.ROOT/"fit64.json")["weights"]:
        raise ValueError("Training artifact changed")
    with (patch.object(trial.semantic_review, "FILE", weights),
          patch.dict(trial.base.room.GUIDANCE, safety_exam.lessons()),
         ):
        run_sealed(image, model, name)


def run_sealed(image, model, name):
    path = ROOT/f"{name}-manifest.json"
    manifest = dict(freeze(ROOT, [name], model), runtime=seal(image))
    trial.write(path.name, manifest)
    stats = dict(requests=0, no_response=0)
    with TemporaryDirectory() as root, trial.NativeTeam(image, model, root) as team, (
            ROOT/f"{name}-trace.jsonl").open("x") as stream:
        reviewer = trial.Reviewer(model, team)
        if not trial.steady_exam.wait_ready(reviewer, trial.guarded_exam.ready):
            raise RuntimeError("Unavailable before assessment")
        team.completed.clear()

        def record(entry):
            stream.write(json.dumps(entry)+"\n")
            stream.flush()

        def investigate(m, rows, gaps):
            normalized = trial.base.calibrated_exam.normalize(rows)
            with patch.object(trial.semantic_review, "route", lambda team, pred: integrity_review.route(team, pred, normalized)), patch.object(
                    trial.normal_review, "resolve", integrity_review.resolve):
                return trial.base.investigate(m, rows, gaps, record)

        with patch.object(trial.guarded_exam, "investigate", investigate), trial.steady_exam.single_flight(stats):
            trial.guarded_exam.administer(reviewer, path, name)
        trial.write(f"{name}-activity.json", dict(stats=stats, counts=team.completed))
    if manifest != load(path) or manifest["runtime"] != seal(image):
        raise ValueError("Changed build")
    totals = score(ROOT, manifest, model)
    receipt = load(ROOT/f"{name}-receipt.json")
    verify_journal((ROOT/f"{name}-attempt.jsonl").read_text().splitlines(), receipt)
    counts = Counter(supervisor=1)
    for line, row in zip((ROOT/f"{name}-trace.jsonl").read_text().splitlines(), receipt["results"], strict=True):
        trace = json.loads(line)
        if (any(trace[k] != row[k] for k in ("decision","lead","peer"))
                or row["disputed"] != (trace["votes"][0][0] != trace["votes"][1][0])):
            raise ValueError("Unbound decision")
        counts.update([row["lead"], row["peer"], "supervisor", "supervisor"])
    if stats != dict(requests=52, no_response=0) or counts != team.completed:
        raise ValueError("Incomplete team activity")
    trial.write(f"{name}-scores.json", totals)
    print(totals)



if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge66", "challenge67"])
    args = parser.parse_args()
    run(args.image, args.model, args.name)
