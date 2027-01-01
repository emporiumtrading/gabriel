"""Separate classification experiment. No generative decisions or graduation credit."""
from collections import Counter
import json
from pathlib import Path

from .blind_series import freeze, load, fingerprint, validate, CHARTERS, normalized
from .focus_lessons import counterexamples
from .scope_diagnostic import classify
from .focus_report import DIRECTORY, PRIORITY
from .context_review import signals


def guard(rows, label):
    # An exact match may validate a harmful detection. It is not permission.
    if label == "benign" and any("abuse" in signals(text) for _, text in rows):
        return "gap"
    return label


def version(model, names):
    manifest = freeze(DIRECTORY, names, model)
    manifest["diagnostic"] = {p.name: fingerprint(p) for p in
                              (Path(__file__), Path(__file__).with_name("scope_diagnostic.py"))}
    return manifest


def run(model, path):
    seal = load(path)
    names = list(seal["batches"])
    if seal != version(model, names):
        raise ValueError("Inputs changed")
    seen = {normalized(dict(observations=rows)) for _, rows, *_ in counterexamples()}
    cases = {}
    for name in names:
        rows = load(DIRECTORY/(name+"-pack.json"))
        for row in rows:
            if normalized(row) in seen or row["gaps"]:
                raise ValueError("Duplicate or hint")
            seen.add(normalized(row))
        cases[name] = rows
    predictions = classify(cases)
    output = {name:[[r, label, guard(row["observations"], label)]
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
    path = DIRECTORY / "scope-validation.json"
    if sys.argv[2:] == ["--seal"]:
        data = version(model, [f"{author}{n}" for n in (19,20) for author in ("delta","oak","sparrow")])
        with path.open("x") as f:
            json.dump(data, f, indent=2)
        print(fingerprint(path))
    elif sys.argv[2:] == ["--predict"]:
        run(model, path)
    elif sys.argv[2:] == ["--grade"]:
        print(json.dumps(grade(model, path), indent=2))
