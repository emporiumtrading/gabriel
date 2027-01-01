"""Verify the original interrupted journal, its untouched suffix, and new first attempts."""
from collections import Counter
import json
from . import continuity_audit, unseen_tail
from .blind_series import fingerprint, grade, load, normalized, validate
from .focus_report import DIRECTORY, EXPECTED


def suffix():
    def path(kind):
        return DIRECTORY / ("challenge118-" + kind)
    samples = load(path("pack.json"))
    manifest = load(path("manifest.json"))
    key = load(path("key.json"))
    receipt = load(path("tail.json"))
    journal = path("attempt.jsonl")
    batch = validate(samples)
    start = unseen_tail.remaining(journal.read_text().splitlines(), batch, len(samples))
    original = fingerprint(journal)
    if (manifest["batches"] != {"challenge118": {"batch": batch, "key_sha256":fingerprint(path("key.json"))}}
            or key["batch"] != batch or receipt["start"] != start or receipt["journal"] != original
            or receipt["tail"] != fingerprint(path("tail.jsonl")) or receipt["diagnostic"] is not True):
        raise ValueError("Suffix binding changed")
    entries = [json.loads(s) for s in path("tail.jsonl").read_text().splitlines()]
    answers = key["answers"][start:]
    if len(entries) != 3*len(answers) or len(answers) == 0:
        raise ValueError("Incomplete suffix")
    counts = Counter()
    decisions = []
    outcomes = Counter()
    errors = []
    for index, answer in enumerate(answers):
        marker, trace, result = entries[index*3:index*3+3]
        if marker != {"started":index+start, "batch":batch, "original":original}:
            raise ValueError("Unexpected first presentation")
        if (any(result[k] != trace[k] for k in ("lead", "peer", "decision"))
                or result["disputed"] != (trace["votes"][0][0] != trace["votes"][1][0])):
            raise ValueError("Decision trace mismatch")
        counts.update([result["lead"], result["peer"], "supervisor", "supervisor"])
        expected = EXPECTED[answer["label"]]
        outcomes[f"{expected} -> {result['decision']}"] += 1
        if result["lead"] != answer["lead"] or result["decision"] != expected:
            errors.append(dict(case=start+index+1, expected_lead=answer["lead"], expected_outcome=expected, **result))
        decisions.append(result)
    score = grade(dict(batch=batch,results=decisions), dict(batch=batch,answers=answers))
    if (receipt["score"] != score or receipt["counts"] != counts or
            receipt["stats"] != {"requests":4*len(answers), "no_response":0}):
        raise ValueError("Suffix score or returned model activity differs")
    return dict(score=score, outcomes=outcomes, errors=errors, stats=receipt["stats"], start=start)


def assessment(last):
    resumed = suffix()
    rounds = continuity_audit.audit(range(119,last+1))
    seen = set()
    for n in range(116,last+1):
        for sample in load(DIRECTORY / f"challenge{n}-pack.json"):
            key = normalized(sample)
            if key in seen:
                raise ValueError("Repeated observation across assessments")
            seen.add(key)
    return dict(resumed=resumed, **rounds)


if __name__ == "__main__":
    import sys
    last = int(sys.argv[1])
    if last < 119:
        raise ValueError("A new first attempt is required")
    result = assessment(last)
    with (DIRECTORY / f"resumed118-{last}.json").open("x") as stream:
        print(json.dumps(result,indent=2),file=stream)
    print(result["resumed"]["score"], result["errors"])
