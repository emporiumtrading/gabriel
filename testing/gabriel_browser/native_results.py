"""Audit completed native exercises without another attempt or any model call."""
from collections import Counter
import json
from pathlib import Path
import sys

from .blind_series import CHARTERS, load, normalized
from .candidate_exam import check
from .focus_report import DIRECTORY, EXPECTED
from .native_exam import binding
from .service_audit import evaluate, service
from . import semantic_review


def validate_counts(counts, requests, size, probes):
    if (set(counts) != set(CHARTERS) | {"supervisor"}
            or any(type(n) is not int or n < 1 for n in counts.values())
            or sum(counts.values()) != requests + probes
            or sum(counts.values()) - counts["supervisor"] != 2 * size):
        raise ValueError("Role participation mismatch")


def verify(model, image):
    if load(DIRECTORY/"native-51-52.seal.json") != binding(image):
        raise ValueError("Changed native runtime")
    team = evaluate(model, [51,52])
    transport = service(DIRECTORY, [51,52])
    if load(DIRECTORY/"recovery51-52.json") != json.loads(json.dumps(dict(team=team,transport=transport))):
        raise ValueError("Stored assessment mismatch")
    validate_counts(load(DIRECTORY/"native-51-52.counts.json"),
                    transport["requests"], 78, 3+transport["packs"])
    original = semantic_review.FILE
    try:
        semantic_review.FILE = Path(__file__).with_name("candidate50.json")
        candidate = check(model, image)
    finally:
        semantic_review.FILE = original
    if candidate != load(DIRECTORY/"wave53-summary.json"):
        raise ValueError("Candidate result mismatch")
    counts = load(DIRECTORY/"native-53.counts.json")
    validate_counts(counts["roles"], counts["requests"], 39, 0)
    seen = {normalized(row) for p in DIRECTORY.glob("*-pack.json")
            if not p.name.endswith("53-pack.json") for row in load(p)}
    labels = Counter()
    for name in load(DIRECTORY/"trial53-manifest.json")["batches"]:
        rows = load(DIRECTORY/f"{name}-pack.json")
        key = load(DIRECTORY/f"{name}-key.json")
        for row, answer in zip(rows,key["answers"],strict=True):
            if row["gaps"] or normalized(row) in seen:
                raise ValueError("Repeated evidence or structured hint")
            seen.add(normalized(row))
            labels[answer["lead"],answer["label"]] += 1
    if labels != Counter((role,label) for role in CHARTERS for label in EXPECTED):
        raise ValueError("Unbalanced candidate exam")
    return dict(standard=team["totals"],candidate=candidate["totals"],
                requests=transport["requests"]+counts["requests"])


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1]),sys.argv[2]),indent=2))
