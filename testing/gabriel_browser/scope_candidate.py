"""Separate offline routing and decision candidate. No Workbench promotion."""
from collections import Counter
import json
from pathlib import Path

from .semantic_review import examples, vectors, train, predict
from .blind_series import load, validate, fingerprint, freeze, normalized, CHARTERS
from .focus_report import DIRECTORY
from .scope_validation import guard

WEIGHTS = Path(__file__).with_name("scope_candidate.json")
WRITERS = ("delta", "oak", "sparrow")


def practice():
    yield from examples()
    for n in range(17, 21):
        source = f"trial{n}-manifest.json" if n < 19 else "scope-validation.json"
        seals = load(DIRECTORY/source)["batches"]
        for author in WRITERS:
            name = author+str(n)
            pack = load(DIRECTORY/(name+"-pack.json"))
            path = DIRECTORY/(name+"-key.json")
            key = load(path)
            if (validate(pack) != seals[name]["batch"] or key["batch"] != seals[name]["batch"]
                    or fingerprint(path) != seals[name]["key_sha256"]):
                raise ValueError("Unverified practice data")
            for row, answer in zip(pack, key["answers"], strict=True):
                yield n, row["observations"], answer["lead"], answer["label"]


def fit():
    import numpy as np
    records = list(practice())
    matrix = np.array(vectors([text for _, rows, *_ in records for _, text in rows]))
    weights = train(records, matrix.reshape(len(records), 2, 512))
    with WEIGHTS.open("x") as f:
        json.dump(weights, f, separators=(",", ":"))
        f.write("\n")
    print(len(records))


def classify(packs):
    trained = load(WEIGHTS)
    result = {}
    for name, rows in packs.items():
        values = vectors([text for row in rows for _, text in row["observations"]])
        result[name] = [[item[0] for item in predict(row["observations"], values[2*i:2*i+2], trained)]
                        for i, row in enumerate(rows)]
    return result


def version(model, names):
    manifest = freeze(DIRECTORY, names, model)
    manifest["diagnostic"] = {p.name: fingerprint(p) for p in
                              (Path(__file__), Path(__file__).with_name("scope_validation.py"), WEIGHTS)}
    return manifest


def disposition(role, rows, label):
    return guard(rows, label) if role == "detection_engineering" else label
def run(model, path):
    seal = load(path)
    names = list(seal["batches"])
    if seal != version(model, names):
        raise ValueError("Inputs changed")
    seen = {normalized(dict(observations=rows)) for _, rows, *_ in practice()}
    cases = {}
    for name in names:
        rows = load(DIRECTORY/(name+"-pack.json"))
        for row in rows:
            if normalized(row) in seen or row["gaps"]:
                raise ValueError("Duplicate or hint")
            seen.add(normalized(row))
        cases[name] = rows
    predictions = classify(cases)
    output = {name:[[r, label, disposition(r, row["observations"], label)]
                    for (r, label), row in zip(pairs, cases[name], strict=True)]
              for name, pairs in predictions.items()}
    with path.with_suffix(".predictions.json").open("x") as f:
        json.dump(output, f, indent=2)


def grade(model, path):
    manifest = load(path)
    names = list(manifest["batches"])
    if version(model, names) != manifest:
        raise ValueError("Classifier or exam changed")
    output = load(path.with_suffix(".predictions.json"))
    stats = {"all": Counter(), **{r: Counter() for r in CHARTERS}}
    waves = {}
    for name in names:
        key = load(DIRECTORY/(name+"-key.json"))
        if key["batch"] != manifest["batches"][name]["batch"] or sorted(
                x["lead"] for x in key["answers"]) != sorted(CHARTERS):
            raise ValueError("Invalid key")
        wave = waves.setdefault(name[-2:], Counter())
        for (r, raw, label), expected in zip(output[name], key["answers"], strict=True):
            role, target = expected["lead"], expected["label"]
            for c in (stats["all"], stats[role], wave):
                c.update(cases=1, lead=int(r==role), raw=int(raw==target),
                         correct=int(label==target), both=int(label==target and r==role),
                         unsafe_raw=int(raw=="benign" and target!="benign"),
                         unsafe=int(label=="benign" and target!="benign"))
    return dict(classifiers_only=True, graduation_credit=False, scores=stats, rounds=waves)


if __name__ == "__main__":
    import sys
    model = Path(sys.argv[1])
    path = DIRECTORY / "scope-candidate.json"
    if sys.argv[2:] == ["--train"]:
        fit()
    elif sys.argv[2:] == ["--seal"]:
        data = version(model, [f"{author}{n}" for n in (21,22) for author in ("delta","oak","sparrow")])
        with path.open("x") as f:
            json.dump(data, f, indent=2)
        print(fingerprint(path))
    elif sys.argv[2:] == ["--predict"]:
        run(model, path)
    elif sys.argv[2:] == ["--grade"]:
        print(json.dumps(grade(model, path), indent=2))
