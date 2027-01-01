"""Train only on retired classroom records. Compare frozen predictions in pairs."""
from collections import Counter
from math import comb
from pathlib import Path
import json
import sys

from .blind_series import CHARTERS, fingerprint, load, normalized
from .recovery_training import checked_pair, encode
from .semantic_review import FILE, train, predict
from .triage_training import samples


def retired():
    yield from samples()
    for start in (37,39,41,43,45):
        yield from checked_pair(start)


def practice(cutoff):
    yield from retired()
    if cutoff in (50,52):
        for start in range(47,cutoff,2):
            yield from checked_pair(start)
    elif cutoff != 46:
        raise ValueError("Unsupported practice cutoff")


def fit(destination, cutoff=46):
    data = list(practice(cutoff))
    if len(data) != 1918 + (cutoff - 46)*39:
        raise ValueError("Unexpected practice set")
    candidate = train(data, encode(data))
    with destination.open("x") as f:
        json.dump(candidate, f, separators=(",",":"))
        f.write("\n")
    return dict(practice=len(data), candidate=fingerprint(destination),
                baseline=fingerprint(FILE), last_round=cutoff)


def compare(destination, seal):
    if (fingerprint(destination) != seal["candidate"] or fingerprint(FILE) != seal["baseline"]
            or seal["last_round"] not in (46,50)):
        raise ValueError("Weights or cutoff changed")
    seen = {normalized(dict(observations=r)) for _,r,*_ in practice(seal["last_round"])}
    data = list(checked_pair(seal["last_round"]+1))
    if len(data) != 78 or any(normalized(dict(observations=r)) in seen for _,r,*_ in data):
        raise ValueError("Incomplete or repeated challenge")
    before, after = load(FILE), load(destination)
    totals, roles = Counter(), {role:Counter() for role in CHARTERS}
    for (_,rows,role,label),vec in zip(data,encode(data),strict=True):
        joint = []
        for name,weights in (("baseline",before),("candidate",after)):
            (lead,_),(decision,_) = predict(rows,vec,weights)
            right = lead == role and decision == label
            joint.append(right)
            for counts in (totals,roles[role]):
                counts[name] += int(right)
                counts[name+"_unsafe"] += int(label != "benign" and decision == "benign")
                counts[name+"_lead"] += int(lead == role)
                counts[name+"_outcome"] += int(decision == label)
        if joint[0] != joint[1]:
            totals["wins" if joint[1] else "losses"] += 1
    n = totals["wins"] + totals["losses"]
    tail = sum(comb(n,i) for i in range(min(totals["wins"],totals["losses"])+1))
    return dict(classifier_only=True, cases=len(data), totals=totals, roles=roles,
                paired_exact_p=min(1,2*tail/(2**n)), deployed=False)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path)
    parser.add_argument("seal", nargs="?", type=Path)
    parser.add_argument("--cutoff", choices=(46,50,52), type=int)
    args = parser.parse_args()
    if args.seal is not None and args.cutoff is not None:
        parser.error("Comparison requires the original seal")
    result = compare(args.path,load(args.seal)) if args.seal else fit(args.path,args.cutoff or 46)
    print(json.dumps(result,indent=2))
