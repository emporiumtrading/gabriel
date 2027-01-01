"""Admission and failure controls for future on-device classroom attempts."""
import json
from pathlib import Path
import sys
from .blind_exam import validate, investigate
from .blind_series import build, load
from .incident_classroom import infer, DECISIONS
from .semantic_review import assess


def ready(model):
    rows = [["1", "Receiver check."], ["2", "No records available."]]
    if not assess(rows):
        return False
    choice, ref = infer(model, "Check available evidence and cite one record.", rows, [],
                        list(DECISIONS.values()))
    return choice is not None and ref in (0, 1)


def administer(model, manifest, name, *, health=None):
    health = health or ready
    directory = manifest.parent
    record = load(manifest)
    expected = record["batches"][name]["batch"]
    if build(model) != record["build"]:
        raise ValueError("Reviewer changed")
    output = directory / (name + "-receipt.json")
    journal = directory / (name + "-attempt.jsonl")
    if output.exists() or journal.exists():
        raise ValueError("Existing attempt must be retained")
    if not health(model):
        raise RuntimeError("Local reviewer unavailable. No case presented.")
    rows = load(directory/(name + "-pack.json"))
    if validate(rows) != expected:
        raise ValueError("Unexpected evidence")
    results = []
    with journal.open("x") as out:
        for index, row in enumerate(rows):
            out.write(json.dumps(dict(started=index, batch=expected))+"\n")
            out.flush()
            lead, peer, decision, disputed = investigate(model, row["observations"], row["gaps"])
            entry = dict(lead=lead, peer=peer, decision=decision, disputed=disputed)
            results.append(entry)
            out.write(json.dumps(entry)+"\n")
            out.flush()
            if decision is None and index+1 < len(rows) and not health(model):
                raise RuntimeError("Generation unavailable. Attempt retained, later cases unpresented.")
    with output.open("x") as out:
        json.dump(dict(batch=expected, results=results), out)


if __name__ == "__main__":
    model = Path(sys.argv[1])
    if sys.argv[2:] == ["--check"]:
        if not ready(model):
            sys.exit("No usable local generation. Stop before opening an exam.")
        print("Local classifier and reviewer responded")
    else:
        administer(model, Path(sys.argv[2]), sys.argv[3])
