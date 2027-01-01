"""Score only closed journal entries. A missing response never counts as a pass."""
import json
from collections import Counter
from . import followup_audit as audit
from .partial_review import prefix
from .blind_series import fingerprint, load, validate, CHARTERS, grade


def check(number):
    name = f"challenge{number}"
    def path(suffix):
        return audit.exam.ROOT/f"{name}-{suffix}"
    manifest = load(path("manifest.json"))
    pack = load(path("pack.json"))
    key = load(path("key.json"))
    batch = validate(pack)
    if (key["batch"] != batch or sorted(a["lead"] for a in key["answers"]) != sorted(CHARTERS)
            or manifest["batches"] != {name: dict(batch=batch, key_sha256=fingerprint(path("key.json")))}):
        raise ValueError("Unbound evidence")
    lines = path("attempt.jsonl").read_text().splitlines()
    entries = prefix(lines, batch, len(pack))
    if len(lines)%2:
        raise ValueError("Open journal")
    traces = [json.loads(s) for s in path("trace.jsonl").read_text().splitlines()]
    completed = [row for row in entries if row["decision"] is not None]
    for row, trace in zip(completed, traces, strict=True):
        if (any(trace[k]!=row[k] for k in ("lead","peer","decision"))
                or row["disputed"] != (trace["votes"][0][0] != trace["votes"][1][0])):
            raise ValueError("Mismatched trace")
    if path("receipt.json").exists() and load(path("receipt.json")) != dict(batch=batch,results=entries):
        raise ValueError("Receipt mismatch")
    eligible = len(entries)==len(pack)==len(completed)
    summary = grade(dict(batch=batch,results=entries), dict(batch=batch,answers=key["answers"][:len(entries)]))
    if eligible and audit.check(number)["totals"] != dict(summary,receipt_sha256=fingerprint(path("receipt.json"))):
        raise ValueError("Score mismatch")
    outcomes = Counter()
    for k,row in zip(key["answers"], entries):
        outcomes[audit.EXPECTED[k["label"]] + " -> " + (row["decision"] or "unavailable")] += 1
    return dict(complete=eligible, unpresented=len(pack)-len(entries), scores=summary, outcomes=outcomes)
