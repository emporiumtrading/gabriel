"""Evaluate scoped authority decisions on separate, closed observation and key files."""
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from collections import Counter
from gabriel.identity import permission_review
from . import native_exam
from .blind_series import fingerprint, load, validate
from .incident_classroom import infer


def present(pack, record, model, image):
    rows = load(pack)
    batch = validate(rows)
    seal = dict(pack=batch, reviewer=fingerprint(model), image=image,
                examination=fingerprint(Path(__file__)), lesson=fingerprint(Path(permission_review.__file__)))
    with record.open("x") as stream, TemporaryDirectory() as temp:
        def write(value):
            print(json.dumps(value), file=stream, flush=True)
        write(seal)
        with native_exam.NativeTeam(image, model, temp) as team:
            for index, row in enumerate(rows):
                write(dict(presented=index))
                votes = []
                for role, task, options in permission_review.QUESTIONS:
                    reviewer = native_exam.Reviewer(model, team, role)
                    choice, ref = infer(reviewer, task, row["observations"], row["gaps"], options)
                    if type(choice) != int or choice not in range(4) or ref not in (0, 1):
                        raise RuntimeError("Incomplete role review")
                    votes.append((choice, ref))
                write(dict(votes=votes, decision=permission_review.disposition(*(v[0] for v in votes))))
            write(dict(counts=team.completed))


def grade(pack, key, record):
    rows = load(pack)
    answers = load(key)
    start, *journal, finish = [json.loads(line) for line in record.read_text().splitlines()]
    if (validate(rows) != answers["batch"] or start["pack"] != answers["batch"]
            or start["lesson"] != fingerprint(Path(permission_review.__file__))
            or start["examination"] != fingerprint(Path(__file__))
            or len(journal) != 2 * len(rows) or len(rows) != len(answers["labels"])
            or finish["counts"] != {role: len(rows) for role, _, _ in permission_review.QUESTIONS}):
        raise ValueError("Evidence, lesson or activity mismatch")
    outcomes = Counter()
    for index, expected in enumerate(answers["labels"]):
        marker, trace = journal[2 * index:2 * index + 2]
        votes = trace["votes"]
        if (marker != {"presented": index} or len(votes) != 3
                or any(type(x) != int or x not in range(4) or i not in (0, 1) for x, i in votes)
                or trace["decision"] != permission_review.disposition(*(v[0] for v in votes))):
            raise ValueError("Journal mismatch")
        outcomes[f"{expected} -> {trace['decision']}"] += 1
    return dict(cases=len(rows), outcomes=outcomes, calls=3*len(rows), journal=fingerprint(record))


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["present", "grade"])
    for field in ("pack", "record", "argument"):
        parser.add_argument(field, type=Path)
    parser.add_argument("image", nargs="?")
    args = parser.parse_args()
    if args.action == "present":
        present(args.pack, args.record, args.argument, args.image)
    else:
        print(json.dumps(grade(args.pack, args.argument, args.record), indent=2))
