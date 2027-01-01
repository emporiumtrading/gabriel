"""Verify and bind the unpresented remainder after an interrupted permission exercise."""
from pathlib import Path
import json
import sys
from .blind_series import fingerprint, load, validate


def remainder(prefix, output, model):
    path = lambda base, kind: base.with_name(base.name + "-" + kind)
    rows = load(path(prefix, "pack.json"))
    key = load(path(prefix, "key.json"))
    journal = path(prefix, "attempt.jsonl")
    lines = [json.loads(s) for s in journal.read_text().splitlines()]
    header, started = lines
    if (header["reviewer"] != fingerprint(model) or header["pack"] != validate(rows)
            or key["batch"] != header["pack"] or started != {"presented": 0}):
        raise ValueError("Expected a first case interrupted before its first decision")
    tail = rows[1:]
    excluded = dict(first_case=0, reason="no returned decision", journal_sha256=fingerprint(journal),
                    pack_sha256=fingerprint(path(prefix,"pack.json")), key_sha256=fingerprint(path(prefix,"key.json")))
    for kind, value in [("pack.json", tail), ("key.json",dict(batch=validate(tail),labels=key["labels"][1:],origin=excluded))]:
        with path(output,kind).open("x") as f:
            print(json.dumps(value,indent=2),file=f)


if __name__=="__main__":
    remainder(*(Path(arg) for arg in sys.argv[1:]))
