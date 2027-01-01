"""Sealed classifier-only diagnostic, separate from the local reviewer."""
from collections import Counter
import json
from pathlib import Path
import sys

from .blind_series import CHARTERS, build, fingerprint, freeze, load, normalized, validate
from .focus_report import DIRECTORY
from .scope_diagnostic import classify
from .semantic_review import intelligence_lessons

NAMES = [a+str(n) for n in (25, 26) for a in ("delta", "oak", "sparrow")]
MANIFEST = DIRECTORY/"intelligence-diagnostic.json"
RESULTS = DIRECTORY/"intelligence-predictions.json"


def write(path, data):
    with path.open("x") as out:
        json.dump(data, out, indent=2)
        out.write("\n")


def version(model):
    return {**build(model), **{p.name: fingerprint(p) for p in
                              (Path(__file__), Path(__file__).with_name("scope_diagnostic.py"))}}


def predict_all(model):
    seal = freeze(DIRECTORY, NAMES, model)
    seal["build"] = version(model)
    write(MANIFEST, seal)
    packs = {n: load(DIRECTORY/(n+"-pack.json")) for n in NAMES}
    lessons = {normalized(dict(observations=rows)) for _, rows, *_ in intelligence_lessons()}
    for name, rows in packs.items():
        if validate(rows) != seal["batches"][name]["batch"] or any(
                r["gaps"] or normalized(r) in lessons for r in rows):
            raise ValueError("Review evidence before proceeding")
    write(RESULTS, classify(packs))


def grade(model):
    seal = load(MANIFEST)
    if seal["build"] != version(model):
        raise ValueError("Different build")
    output = load(RESULTS)
    stats = {r: Counter() for r in ["all", "25", "26", *CHARTERS]}
    for name in NAMES:
        path = DIRECTORY/(name+"-key.json")
        key = load(path)
        batch = validate(load(DIRECTORY/(name+"-pack.json")))
        if (key["batch"] != batch or seal["batches"][name] != dict(
                batch=batch, key_sha256=fingerprint(path)) or
                sorted(k["lead"] for k in key["answers"]) != sorted(CHARTERS)):
            raise ValueError("Evidence or key mismatch")
        for (role, label), answer in zip(output[name], key["answers"], strict=True):
            routed = role == answer["lead"]
            correct = label == answer["label"]
            for bucket in ("all", name[-2:], answer["lead"]):
                stats[bucket].update(cases=1, lead=int(routed), outcome=int(correct),
                                     both=int(routed and correct), unsafe=int(label=="benign" and not correct))
    return dict(classifiers_only=True, graduation_credit=False, predictions=fingerprint(RESULTS), scores=stats)


if __name__ == "__main__":
    model = Path(sys.argv[1])
    if sys.argv[2:] == ["--predict"]:
        predict_all(model)
    elif sys.argv[2:] == ["--grade"]:
        print(json.dumps(grade(model), indent=2))
