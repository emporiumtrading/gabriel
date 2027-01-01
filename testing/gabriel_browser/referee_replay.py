"""Replay recorded votes with the later policy. Never issue a new attempt."""
from collections import Counter
import json
from pathlib import Path

from . import evidence_referee, calibrated_exam
from .blind_series import load, fingerprint
from .focus_report import DIRECTORY, EXPECTED
from .recovery_training import encode
from .semantic_review import predict, FILE


def replay(*, practice):
    weights = FILE.with_name("candidate52.json")
    if fingerprint(weights) != calibrated_exam.WEIGHTS:
        raise ValueError("Unexpected weights")
    classifier = load(weights)
    waves = (56,57) if practice else (58,)
    trace = "supervised56-57.jsonl" if practice else "referee58.jsonl"
    cases = []
    for wave in waves:
        for name in load(DIRECTORY/f"trial{wave}-manifest.json")["batches"]:
            rows = load(DIRECTORY/f"{name}-pack.json")
            answers = load(DIRECTORY/f"{name}-key.json")["answers"]
            for row, answer in zip(rows,answers,strict=True):
                cases.append((row["gaps"],calibrated_exam.normalize(row["observations"]),
                              answer["lead"],answer["label"]))
    stats = Counter()
    lines = (DIRECTORY/trace).read_text().splitlines()
    for (gaps,rows,role,label),vec,line in zip(cases,encode(cases),lines,strict=True):
        entry = json.loads(line)
        _,prior = predict(rows,vec,classifier)
        harm = (calibrated_exam.confirmed_loss(rows) or calibrated_exam.room.explicit_harm(rows)
                or (entry["lead"]=="alert_triage" and calibrated_exam.confirmed_effect(rows)))
        verdict,reason = evidence_referee.resolve(
            rows,gaps,prior,entry["votes"],entry["finding"],harm)
        final = calibrated_exam.protect_clearance(rows,verdict)
        if final != verdict:
            reason = "scope_guard"
        if not practice and (final,reason,prior[0]) != (entry["decision"],entry["reason"],entry["prior"]):
            raise ValueError("Decision mismatch")
        good = final == EXPECTED[label]
        was = entry["decision"] == EXPECTED[label]
        stats.update(cases=1,correct=int(good),both=int(good and role==entry["lead"]),
                     fixed=int(good and not was),regression=int(was and not good),
                     unsafe=int(label!="benign" and final=="benign"),
                     missed_harm=int(label=="attack" and not good))
    return stats


if __name__ == "__main__":
    if replay(practice=True)!=load(DIRECTORY/"referee58-retrospective.json")["totals"]:
        raise ValueError("Practice result mismatch")
    print(json.dumps(replay(practice=False),indent=2))
