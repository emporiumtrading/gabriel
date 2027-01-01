"""Extend practice with completed reviewed packs only. Never learn from missing reviews."""
from pathlib import Path
from collections import Counter
import sys
import json

from .blind_series import fingerprint, load, normalized, validate
from .evidence_training import curriculum
from .focus_report import DIRECTORY
from .review_audit import verify_journal
from .semantic_review import train, predict, vectors, FILE


def checked_pair(start):
    audit = load(DIRECTORY/f"team{start}-{start+1}.json")
    for wave in (start, start+1):
        manifest = load(DIRECTORY/f"trial{wave}-manifest.json")
        scores = load(DIRECTORY/f"trial{wave}-scores.json")
        for name, seal in manifest["batches"].items():
            pack = load(DIRECTORY/(name+"-pack.json"))
            keypath = DIRECTORY/(name+"-key.json")
            key = load(keypath)
            journal = DIRECTORY/(name+"-attempt.jsonl")
            receipt = DIRECTORY/(name+"-receipt.json")
            result = load(receipt)
            if (audit["journals"][name] != fingerprint(journal)
                    or scores[name]["receipt_sha256"] != fingerprint(receipt)
                    or validate(pack) != seal["batch"] or result["batch"] != seal["batch"]
                    or key["batch"] != seal["batch"] or fingerprint(keypath) != seal["key_sha256"]):
                raise ValueError("Unverified classroom pair")
            verify_journal(journal.read_text().splitlines(), result)
            for row, answer, decision in zip(pack,key["answers"],result["results"],strict=True):
                if decision["decision"] is not None:
                    yield wave, row["observations"], answer["lead"], answer["label"]


def practice():
    yield from curriculum()
    yield from checked_pair(31)


def encode(samples):
    import numpy as np
    sentences = [text for _,rows,*_ in samples for _,text in rows]
    matrix = np.concatenate([np.asarray(vectors(sentences[i:i+64])) for i in range(0,len(sentences),64)])
    return matrix.reshape(len(samples),2,512)


def compare(samples, embedded, weights):
    stats = Counter()
    for (_, rows, role, label), features in zip(samples,embedded,strict=True):
        (lead,_),(outcome,_) = predict(rows,features,weights)
        stats.update(cases=1, lead=int(role==lead), outcome=int(label==outcome),
                     joint=int(role==lead and label==outcome), unsafe=int(outcome=="benign" and label!="benign"))
    return stats


def fit(path):
    train_set, validation = list(practice()), list(checked_pair(33))
    if len(train_set) != 1353 or len(validation) != 76:
        raise ValueError("Unexpected exercise count")
    seen = {normalized(dict(observations=r)) for _,r,*_ in train_set}
    if any(normalized(dict(observations=r)) in seen for _,r,*_ in validation):
        raise ValueError("Validation overlap")
    weights = train(train_set, encode(train_set))
    features = encode(validation)
    with path.open("x") as f:
        json.dump(weights, f, separators=(",",":"))
        f.write("\n")
    return dict(classifiers_only=True, practice=len(train_set), candidate=fingerprint(path),
                original=compare(validation,features,load(FILE)), updated=compare(validation,features,weights))


if __name__ == "__main__":
    print(json.dumps(fit(Path(sys.argv[1])),indent=2))
