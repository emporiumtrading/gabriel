"""Run only the never-presented suffix of an interrupted scope exam.

Original attempts remain immutable. A failed or started case is never resubmitted.
The separate receipt is diagnostic and cannot turn a failed pack into a pass.
"""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from . import scope_exam, integrity_exam as base
from .blind_series import build, fingerprint, grade, load, validate
from .partial_review import prefix


def remaining(lines, batch, length):
    if not lines or len(lines) % 2:
        raise ValueError("Missing or open journal")
    attempts = prefix(lines, batch, length)
    if len(attempts) >= length or attempts[-1]["decision"] is not None:
        raise ValueError("No interrupted suffix")
    return len(attempts)


def run_tail(image, model, name):
    def path(suffix):
        return base.ROOT / f"{name}-{suffix}"
    manifest = load(path("manifest.json"))
    rows = load(path("pack.json"))
    batch = validate(rows)
    journal = path("attempt.jsonl")
    original = fingerprint(journal)
    start = remaining(journal.read_text().splitlines(), batch, len(rows))
    if (path("receipt.json").exists() or manifest["build"] != build(model)
            or manifest["runtime"] != base.seal(image)
            or manifest["batches"] != {name:dict(batch=batch,key_sha256=fingerprint(path("key.json")))}):
        raise ValueError("Frozen pack or reviewer changed")
    trial = base.trial
    stats = dict(requests=0, no_response=0)
    results = []
    with TemporaryDirectory() as root, trial.NativeTeam(image, model, root) as team:
        reviewer = trial.Reviewer(model, team)
        if not trial.guarded_exam.ready(reviewer):
            raise RuntimeError("No case presented")
        team.completed.clear()
        with path("tail.jsonl").open("x") as stream, trial.steady_exam.single_flight(stats):
            def record(event):
                stream.write(json.dumps(event)+"\n")
                stream.flush()
            for index in range(start,len(rows)):
                if fingerprint(journal) != original:
                    raise ValueError("Journal changed")
                row = rows[index]
                observations = row["observations"]
                normalized = trial.base.calibrated_exam.normalize(observations)
                record(dict(started=index, batch=batch, original=original))
                with (patch.object(trial.semantic_review, "route",
                                   lambda team,pred:base.integrity_review.route(team,pred,normalized)),
                      patch.object(trial.normal_review, "resolve", base.integrity_review.resolve)):
                    lead, peer, decision, dispute = trial.base.investigate(
                        reviewer, observations, row["gaps"], record)
                result = dict(lead=lead, peer=peer, decision=decision, disputed=dispute)
                results.append(result)
                record(result)
                if decision is None:
                    raise RuntimeError("No decision. Do not repeat.")
        counts = dict(team.completed)
    if stats != dict(requests=4*len(results),no_response=0) or sum(counts.values()) != stats["requests"]:
        raise ValueError("Missing reviewer activity")
    key = load(path("key.json"))
    if key["batch"] != batch or fingerprint(path("key.json")) != manifest["batches"][name]["key_sha256"]:
        raise ValueError("Changed key")
    score = grade(dict(batch=batch,results=results),dict(batch=batch,answers=key["answers"][start:]))
    receipt = dict(diagnostic=True,start=start,score=score,counts=counts,stats=stats,
                   journal=original,tail=fingerprint(path("tail.jsonl")))
    base.trial.write(path("tail.json").name, receipt)
    print(receipt)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    args = parser.parse_args()
    with patch.object(base, "run_sealed", run_tail):
        scope_exam.run(args.image, args.model, "challenge94")
