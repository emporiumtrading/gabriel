"""One independent development wave with frozen retired-only weights."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

from . import semantic_review, steady_exam, guarded_exam
from .blind_series import build, fingerprint, freeze, load, score
from .focus_report import DIRECTORY
from .native_exam import NativeTeam, Reviewer, binding
from .review_audit import verify_journal
from .series_report import summarize

PACKS = ["ice53", "finch53", "glass53"]


def write(name, value):
    with (DIRECTORY/name).open("x") as stream:
        json.dump(value, stream, indent=2)
        stream.write("\n")


def version(image):
    seal = binding(image)
    seal["runner"] = fingerprint(Path(__file__))
    return seal


def check(model, image):
    path = DIRECTORY/"trial53-manifest.json"
    record = load(path)
    if record["build"] != build(model) or record["runtime"] != version(image):
        raise ValueError("Changed assessment")
    if list(record["batches"]) != PACKS:
        raise ValueError("Unexpected packs")
    for name in PACKS:
        journal = DIRECTORY/f"{name}-attempt.jsonl"
        verify_journal(journal.read_text().splitlines(), load(DIRECTORY/f"{name}-receipt.json"))
    counts = load(DIRECTORY/"native-53.counts.json")
    if sum(counts["roles"].values()) != counts["requests"] or counts["no_response"]:
        raise ValueError("Incomplete native responses")
    return summarize(DIRECTORY, ["trial53"])


def attempt(model, image):
    for name in PACKS:
        if (DIRECTORY/f"{name}-attempt.jsonl").exists():
            raise ValueError("Previous attempt")
    record = freeze(DIRECTORY, PACKS, model)
    record["runtime"] = version(image)
    write("trial53-manifest.json", record)
    stats = dict(requests=0, no_response=0)
    with TemporaryDirectory() as root, NativeTeam(image, model, root) as team:
        reviewer = Reviewer(model, team)
        for name in PACKS:
            def health(current):
                ok = steady_exam.wait_ready(current, guarded_exam.ready)
                if ok:
                    team.completed.subtract({"supervisor": 1})
                return ok
            with steady_exam.single_flight(stats):
                guarded_exam.administer(reviewer, DIRECTORY/"trial53-manifest.json",
                                        name, health=health)
            print(name, stats, flush=True)
        write("native-53.counts.json", dict(**stats, roles=team.completed))
    if load(DIRECTORY/"trial53-manifest.json") != record or version(image) != record["runtime"]:
        raise ValueError("Changed assessment")
    write("trial53-scores.json", score(DIRECTORY, record, model))
    write("wave53-summary.json", check(model, image))


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("--audit", action="store_true")
    args = parser.parse_args()
    semantic_review.FILE = Path(__file__).with_name("candidate50.json")
    seal = load(DIRECTORY/"development51-52.json")["seal"]
    if seal["last_round"] != 50 or fingerprint(semantic_review.FILE) != seal["candidate"]:
        raise ValueError("Unexpected candidate")
    if not args.audit:
        attempt(args.model, args.image)
    print(check(args.model, args.image)["totals"])
