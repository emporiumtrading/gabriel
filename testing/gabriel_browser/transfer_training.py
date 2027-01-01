"""Rebuild the offline round 45 candidate. No live data or automatic deployment."""
from pathlib import Path
import json
import sys
from .triage_training import samples, checked_pair
from .recovery_training import train, encode, compare
from .blind_series import fingerprint, load, normalized
from .focus_report import DIRECTORY

FOCUS = {"alert_triage", "threat_intelligence", "threat_hunting"}


def fit(original, destination):
    data = list(samples()) + list(checked_pair(37)) + list(checked_pair(39))
    held = list(checked_pair(41)) + list(checked_pair(43))
    def signatures(records):
        return {normalized(dict(observations=r)) for _,r,*_ in records}
    if len(data) != 1685 or len(held) != 155 or signatures(data) & signatures(held):
        raise ValueError("Changed practice or validation set")
    if fingerprint(original) != load(DIRECTORY/"trial44-manifest.json")["build"]["semantic_weights.json"]:
        raise ValueError("Supply the original round 44 weights")
    candidate = train(data, encode(data))
    features = encode(held)
    results = {}
    for group, roles in [("all",None),("focus",FOCUS)]:
        ids = [i for i,r in enumerate(held) if not roles or r[2] in roles]
        results[group] = {name:compare([held[i] for i in ids],features[ids],weights)
                          for name,weights in [("original",load(original)),("updated",candidate)]}
    with destination.open("x") as f:
        json.dump(candidate,f,separators=(",",":"))
        f.write("\n")
    return dict(practice=len(data),candidate=fingerprint(destination),validation=results)


if __name__ == "__main__":
    print(json.dumps(fit(*map(Path,sys.argv[1:])),indent=2))
