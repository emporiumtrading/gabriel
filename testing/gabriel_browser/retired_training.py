"""Train the next classroom candidate only after both reserved exams close."""
import json
from pathlib import Path
import sys

from .blind_series import fingerprint, load, normalized, validate
from .focus_report import DIRECTORY
from .scope_candidate import practice
from .semantic_review import intelligence_lessons, train, vectors

SOURCES = {21: "scope-candidate", 22: "scope-candidate",
           23: "trial23-manifest", 24: "trial24-manifest",
           25: "intelligence-diagnostic", 26: "intelligence-diagnostic"}


def records():
    yield from practice()
    yield from intelligence_lessons()
    audit = load(DIRECTORY/"team23-24.json")
    if audit["totals"]["cases"] != 78 or audit["totals"]["incomplete"]:
        raise ValueError("Reserved rounds must finish before retirement")
    for wave, source in SOURCES.items():
        batches = load(DIRECTORY/(source+".json"))["batches"]
        for author in ("delta", "oak", "sparrow"):
            name = author+str(wave)
            if wave in (23, 24) and audit["journals"][name] != fingerprint(
                    DIRECTORY/(name+"-attempt.jsonl")):
                raise ValueError("Journal changed")
            pack = load(DIRECTORY/(name+"-pack.json"))
            path = DIRECTORY/(name+"-key.json")
            key = load(path)
            batch = validate(pack)
            if key["batch"] != batch or batches[name] != dict(batch=batch, key_sha256=fingerprint(path)):
                raise ValueError("Practice records changed")
            for row, answer in zip(pack, key["answers"], strict=True):
                yield wave, row["observations"], answer["lead"], answer["label"]


def fit(path):
    import numpy as np
    rows = list(records())
    if len(rows) != 26*39+69:
        raise ValueError("Unexpected training size")
    signatures = {normalized(dict(observations=r)) for _, r, *_ in rows}
    if any(normalized(r) in signatures for pack in DIRECTORY.glob("*2[78]-pack.json") for r in load(pack)):
        raise ValueError("Practice and validation overlap")
    sentences = [text for _, pair, *_ in rows for _, text in pair]
    blocks = [np.array(vectors(sentences[i:i+128])) for i in range(0, len(sentences), 128)]
    weights = train(rows, np.concatenate(blocks).reshape(len(rows), 2, 512))
    with path.open("x") as out:
        json.dump(weights, out, separators=(",", ":"))
        out.write("\n")
    print(len(rows), fingerprint(path))


if __name__ == "__main__":
    fit(Path(sys.argv[1]))
