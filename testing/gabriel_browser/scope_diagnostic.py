"""Measure frozen classifiers independently of the on-device generative reviewer."""
from collections import Counter
import json
from pathlib import Path

from .blind_series import build, fingerprint, load, validate
from .focus_report import DIRECTORY, PRIORITY
from .semantic_review import predict, vectors, FILE


def classify(packs):
    # Finish every prediction before reading a single answer key.
    trained = load(FILE)
    predictions = {}
    for name, rows in packs.items():
        values = vectors([text for row in rows for _, text in row["observations"]])
        predictions[name] = [
            [item[0] for item in predict(row["observations"], values[2*i:2*i+2], trained)]
            for i, row in enumerate(rows)]
    return predictions


def diagnostic(model, waves):
    packs, seals = {}, {}
    for wave in waves:
        manifest = load(DIRECTORY / f"trial{wave}-manifest.json")
        if manifest["build"] != build(model):
            raise ValueError("Candidate changed")
        for name, record in manifest["batches"].items():
            rows = load(DIRECTORY / (name+"-pack.json"))
            if name in packs or validate(rows) != record["batch"]:
                raise ValueError("Repeated or changed pack")
            packs[name], seals[name] = rows, record
    predictions = classify(packs)
    scores = {"total": Counter(), **{r: Counter() for r in PRIORITY}}
    errors = []
    for name, pairs in predictions.items():
        path = DIRECTORY / (name+"-key.json")
        key = load(path)
        if fingerprint(path) != seals[name]["key_sha256"] or key["batch"] != seals[name]["batch"]:
            raise ValueError("Unbound key")
        for index, ((role, label), expected) in enumerate(zip(pairs, key["answers"], strict=True)):
            routed, decided = role == expected["lead"], label == expected["label"]
            for bucket in ("total", expected["lead"]):
                if bucket in scores:
                    scores[bucket].update(cases=1, lead=int(routed), decision=int(decided),
                                          joint=int(routed and decided), unsafe=int(label=="benign" and not decided))
            if not (routed and decided):
                errors.append(dict(pack=name, position=index, role=role, label=label, expected=expected))
    return dict(classifiers_only=True, full_team_qualification=False, scores=scores, errors=errors)


if __name__ == "__main__":
    import sys
    print(json.dumps(diagnostic(Path(sys.argv[1]), [int(n) for n in sys.argv[2:]]), indent=2))
