"""Local, generated case streams. The decision loop receives only observations."""
import hashlib
import json
import sys
from pathlib import Path
from random import SystemRandom
from uuid import uuid4

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tooling.scripts.gabriel_comparison import design
from gabriel.identity.hunt_comparison import (
    freeze,
    rebuild,
    reassess,
    index_rows,
    opportunities,
)


def generate(kinds, field, change):
    random = SystemRandom()
    label, device = uuid4().hex, uuid4().hex
    t = random.randint(10000, 90000)
    gap = random.randint(45, 240)

    def event(kind, when):
        return dict(
            eventclass=kind,
            starttime=when,
            endtime=when,
            device=device,
            **{field: label}
        )

    rows = [event(kind, t + i * gap) for i, kind in enumerate(kinds)]
    random.shuffle(rows)
    precursor = event(kinds[0], t + 1)
    if change == "other device":
        precursor["device"] = uuid4().hex
    if change == "other label":
        precursor[field] = uuid4().hex
    if change == "duplicate":
        precursor = event(kinds[0], t)
    if change == "overlap":
        precursor["endtime"] = t + gap

    def digest(records):
        return hashlib.sha256(json.dumps(records, sort_keys=True).encode()).hexdigest()

    first = dict(
        ref="Q1",
        stage="window",
        at="2026-01-01T00:00:00Z",
        digest=digest(rows),
        rows=rows,
    )
    second = dict(first, ref="Q2", digest=digest([precursor]), rows=[precursor])
    return [first, second]


def investigate(model, receipts):
    initial = receipts[:1]
    tests = []
    while opportunities(index_rows(initial), tests):
        answer = design(model, initial, lambda: None, tests)
        if not answer:
            break
        tests.append(dict(answer, checkpoint=1))
    checkpoint = freeze(initial, tests)
    before = reassess(initial, tests)
    after = reassess(receipts, rebuild(receipts, checkpoint))
    return dict(
        tests=len(tests),
        before=before["chain_count"],
        after=after["chain_count"],
        withdrawn=sum(c["changes"]["withdrawn"] for c in after["current"]),
    )


if __name__ == "__main__":
    cases = [
        (["authentication", "file", "share"], "actor", "competing"),
        (["dns", "network", "task"], "program", "duplicate"),
        (["task", "share", "network"], "actor", "other device"),
        (["share", "file", "dns"], "program", "competing"),
        (["authentication", "task", "network"], "actor", "other label"),
        (["file", "task", "network"], "program", "overlap"),
    ]
    answers = []
    for spec in cases:
        result = investigate(sys.argv[1], generate(*spec))
        answers.append(result)
        print(json.dumps(result), flush=True)
    passed = 0
    for (_, _, change), result in zip(cases, answers, strict=True):
        expected = int(change != "competing")
        # An interval ending exactly at B competes for C, but cannot
        # precede B. Only the direct A-to-C link should be withdrawn.
        withdrawals = {"competing": 2, "overlap": 1}.get(change, 0)
        passed += int(
            result["before"] == 1
            and result["after"] == expected
            and result["withdrawn"] == withdrawals
            and result["tests"] == 3
        )
    print(passed, "of", len(cases))
    if passed != len(cases):
        raise SystemExit(1)
