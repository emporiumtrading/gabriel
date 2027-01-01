"""Fit a separate classifier only from previously closed, scored investigations."""
import argparse
from collections import Counter
import json
from pathlib import Path

from .blind_series import fingerprint, load, normalized, validate
from .calibrated_exam import normalize
from .focus_report import DIRECTORY, EXPECTED
from .paired_training import practice
from .recovery_training import encode
from .review_audit import verify_journal
from .semantic_review import train, predict, encoder
from .series_report import summarize


def completed(wave):
    manifest = load(DIRECTORY / f"trial{wave}-manifest.json")
    result = summarize(DIRECTORY, [f"trial{wave}"])
    if result["totals"]["cases"] != 39 or result["totals"]["incomplete"]:
        raise ValueError("Incomplete wave")
    labels = Counter()
    for name, seal in manifest["batches"].items():
        rows = load(DIRECTORY / f"{name}-pack.json")
        key = DIRECTORY / f"{name}-key.json"
        receipt = load(DIRECTORY / f"{name}-receipt.json")
        journal = DIRECTORY / f"{name}-attempt.jsonl"
        if validate(rows) != seal["batch"] or fingerprint(key) != seal["key_sha256"]:
            raise ValueError("Unverified pack")
        verify_journal(journal.read_text().splitlines(),receipt)
        for row,answer in zip(rows,load(key)["answers"],strict=True):
            labels[answer["lead"],answer["label"]] += 1
            yield wave,normalize(row["observations"]),answer["lead"],answer["label"]
    if labels != Counter((role,label) for role in result["joint_by_role"] for label in EXPECTED):
        raise ValueError("Incomplete role coverage")


def samples():
    data = list(practice(52))
    seen = {normalized(dict(observations=r)) for _,r,*_ in data}
    for wave in range(53,59):
        for row in completed(wave):
            signature = normalized(dict(observations=row[1]))
            if signature in seen:
                raise ValueError("Repeated evidence")
            seen.add(signature)
            data.append(row)
    if len(data)!=2386:
        raise ValueError("Unexpected training count")
    return data


def fit(destination):
    data = samples()
    classifier = train(data,encode(data))
    with destination.open("x") as stream:
        json.dump(classifier,stream,separators=(",",":"))
        stream.write("\n")
    return dict(count=len(data),last_round=58,weights=fingerprint(destination),
                encoder=fingerprint(encoder()), trainer=fingerprint(Path(__file__)),
                manifests={str(w):fingerprint(DIRECTORY/f"trial{w}-manifest.json") for w in range(53,59)})


def compare(destination,seal):
    if (seal["weights"]!=fingerprint(destination) or seal["last_round"]!=58
            or seal["encoder"]!=fingerprint(encoder()) or seal["trainer"]!=fingerprint(Path(__file__))
            or seal["manifests"]!={str(w):fingerprint(DIRECTORY/f"trial{w}-manifest.json") for w in range(53,59)}):
        raise ValueError("Changed classifier or inputs")
    data = [*completed(59),*completed(60)]
    seen = {normalized(dict(observations=r)) for _,r,*_ in samples()}
    for _,rows,*_ in data:
        signature = normalized(dict(observations=rows))
        if signature in seen:
            raise ValueError("Training overlap")
        seen.add(signature)
    models = [load(Path(__file__).with_name("candidate52.json")),load(destination)]
    counts = Counter()
    for (_,rows,role,label),vec in zip(data,encode(data),strict=True):
        correct = []
        for name,model in zip(("before","after"),models,strict=True):
            (owner,_),(decision,_) = predict(rows,vec,model)
            correct.append(owner==role and decision==label)
            counts[name] += int(correct[-1])
            counts[name+"_unsafe"] += int(decision=="benign" and label!="benign")
            counts[name+"_benign"] += int(decision==label=="benign")
        if correct[0]!=correct[1]:
            counts["wins" if correct[1] else "losses"]+=1
    return dict(classifier_only=True,cases=len(data),totals=counts,deployed=False)


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("destination",type=Path)
    parser.add_argument("--compare",type=Path)
    args=parser.parse_args()
    result=compare(args.destination,load(args.compare)) if args.compare else fit(args.destination)
    print(json.dumps(result,indent=2))
