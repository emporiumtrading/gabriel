"""Check queue metadata and evidence receipts independently of model inference."""
import json
from pathlib import Path
import sys

from . import steady_exam, guarded_exam
from .blind_series import fingerprint, load
from .evidence_audit import evaluate
from .focus_report import DIRECTORY


def service(directory, waves):
    path = directory/f"service-{waves[0]}-{waves[-1]}.jsonl"
    header, *runs = (json.loads(line) for line in path.read_text().splitlines())
    manifests = [directory/f"trial{wave}-manifest.json" for wave in waves]
    if header != dict(guard=fingerprint(Path(guarded_exam.__file__)),
                      runner=fingerprint(Path(steady_exam.__file__)),
                      manifests={p.name:fingerprint(p) for p in manifests}):
        raise ValueError("Transport or exam changed")
    expected = [name for p in manifests for name in load(p)["batches"]]
    if [r["pack"] for r in runs] != expected or len(expected) != len(set(expected)):
        raise ValueError("Missing or repeated review pack")
    for r in runs:
        if (not r["complete"] or not 0 <= r["no_response"] <= r["requests"]
                or r["requests"] < len(load(directory/(r["pack"]+"-receipt.json"))["results"])):
            raise ValueError("Incomplete service record")
    return dict(packs=len(runs), service_log=fingerprint(path),
                requests=sum(r["requests"] for r in runs),
                missing_replies=sum(r["no_response"] for r in runs),
                seconds=round(sum(r["seconds"] for r in runs),1))


if __name__ == "__main__":
    waves = list(map(int, sys.argv[2:]))
    print(json.dumps(dict(team=evaluate(Path(sys.argv[1]),waves), transport=service(DIRECTORY,waves)),indent=2))
