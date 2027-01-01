"""Offline contrastive lessons with separate questions for the four practice roles."""
from pathlib import Path
import json

from .blind_series import fingerprint, load, normalized, validate
from .focus_report import DIRECTORY
from .retired_training import records
from .semantic_review import train, vectors

# For each initial signal, vary only what the second source establishes.
LESSONS = {
    "dfir_evidence": [
        ("Evidence vault reports a changed fingerprint on import.",
         "The signed manifest identifies the compressed and original forms. Both hashes verify against the correct form.",
         "The original hash ledger and witness receipt are unavailable.",
         "The examiner admitted replacing the original with an altered file. The immutable log confirms replacement."),
        ("The disk capture reached storage before the recorded handoff.",
         "The two timestamps use separate time zones. The normalized custody ledger and signed integrity check both agree.",
         "The original clock offset was never preserved.",
         "The witness confirmed the operator forged the timestamp to hide deletion of protected evidence."),
        ("A new seal number appears on the forensic package.",
         "Both custodians countersigned a documented repack and verified the intact exhibit against its original digest.",
         "The resealing record lacks both identifiers and signatures.",
         "Video and inventory establish deliberate removal of the exhibit and substitution of a blank medium.")],
    "telemetry_health": [
        ("A queue held 320 audit records while forwarding paused.",
         "The planned maintenance ended. All 320 distinct records reached the sink exactly once and none were dropped.",
         "The consumer checkpoint expired before receipt totals could be compared.",
         "An unauthorized operator admitted purging the backlog to suppress evidence and the deletion journal confirms it."),
        ("Two sensors show different arrival rates for the same service.",
         "The documented sampling factor accounts for the difference and the independent sequence audit balances.",
         "Neither sample policy nor source totals were retained.",
         "Change history confirms an intruder disabled one feed to conceal theft."),
        ("The event stream skipped a consecutive block of identifiers.",
         "An approved rollover sent the block to the new shard. Combined sequence checks show full continuity.",
         "The shard map was discarded so record loss cannot be determined.",
         "An administrator admitted erasing the missing block to hide unauthorized access.")],
    "alert_triage": [
        ("Several urgent notifications reference the same source record.",
         "A scheduled drill distributed that event to the documented recipients and the source ledger confirms one test incident.",
         "Routing records are missing and source event identifiers are truncated.",
         "Evidence confirms a malicious routing change concealed real incidents from the duty team."),
        ("The queue collapsed unrelated notices into one low priority incident.",
         "A controlled grouping exercise reconciled each test notice with its expected parent.",
         "An old exception exists but its current scope and responsible team are unknown.",
         "The approver repudiated the change and the operator admitted deliberately hiding a confirmed compromise."),
        ("A closed page reappeared across several shifts.",
         "Independent delivery receipts match one delayed retry of the original acknowledged page.",
         "Only truncated subjects remain. The original identifiers were not saved.",
         "The dispatcher falsified acknowledgements and prevented investigation of actual theft.")],
    "detection_engineering": [
        ("The aggregate count exceeds the rule threshold but the alert did not fire.",
         "The specification evaluates each principal separately. Every principal was below threshold and the boundary control fired.",
         "The rule partition key and expected test labels are missing.",
         "The engineer admitted deliberately excluding the compromised account and suppressed the real incident."),
        ("A correlation fixture produced two hits on a single input.",
         "The test intentionally replayed the same input and the unique-event assertion returned the expected one hit.",
         "The original event key was discarded so a duplicate cannot be established.",
         "An attacker altered the live rule to flood the queue and the operator verified real alerts were suppressed."),
        ("The detector ignored a subset of validation traffic.",
         "All omitted events match the documented negative control. Every required positive fixture fired.",
         "The validation suite has no reference outcomes.",
         "The change owner confirmed an unauthorized exclusion that concealed a verified disclosure.")],
}


def contrasts():
    for role, cases in LESSONS.items():
        for first, *alternatives in cases:
            for label, last in zip(("benign", "gap", "attack"), alternatives, strict=True):
                yield 0, [["Observation",first],["Independent check",last]], role, label


def curriculum():
    yield from records()
    yield from contrasts()
    for pair in (27, 29):
        audit = load(DIRECTORY/f"team{pair}-{pair+1}.json")
        if audit["totals"]["cases"] != 78 or audit["totals"]["incomplete"]:
            raise ValueError("Unfinished assessment")
        for wave in (pair, pair+1):
            manifest = load(DIRECTORY/f"trial{wave}-manifest.json")
            for name, seal in manifest["batches"].items():
                pack = load(DIRECTORY/(name+"-pack.json"))
                keyfile = DIRECTORY/(name+"-key.json")
                key = load(keyfile)
                if (audit["journals"][name] != fingerprint(DIRECTORY/(name+"-attempt.jsonl"))
                    or validate(pack) != seal["batch"] or key["batch"] != seal["batch"]
                    or fingerprint(keyfile) != seal["key_sha256"]):
                    raise ValueError("Changed retired records")
                for row, answer in zip(pack, key["answers"], strict=True):
                    yield wave, row["observations"], answer["lead"], answer["label"]


def fit(path):
    import numpy as np
    rows = list(curriculum())
    if len(rows) != 30*39+105:
        raise ValueError("Unexpected training size")
    texts = [text for _, pair, *_ in rows for _, text in pair]
    matrix = np.concatenate([np.array(vectors(texts[i:i+96])) for i in range(0,len(texts),96)])
    weights = train(rows, matrix.reshape(len(rows),2,512))
    with path.open("x") as out:
        json.dump(weights, out, separators=(",", ":"))
        out.write("\n")
    print(len(rows),fingerprint(path))


if __name__ == "__main__":
    import sys
    fit(Path(sys.argv[1]))
