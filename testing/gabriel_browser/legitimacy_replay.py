"""Diagnostic only. Reuse saved votes without reopening an exam or retraining."""
import json
from pathlib import Path

from . import followup_audit, read_grant, scope_clock
from .blind_series import fingerprint, load
from .focus_report import DIRECTORY, EXPECTED
from .recovery_training import encode
from .semantic_review import predict


def replay(last, policy):
    base = followup_audit.exam.trial.base
    weights = load(Path(__file__).with_name("candidate87.json"))
    changes = []
    total = 0
    for number in range(88, last + 1):
        if number in (94, 97):
            continue
        followup_audit.check(number)
        def path(suffix):
            return DIRECTORY / f"challenge{number}-{suffix}"
        labels = load(path("key.json"))["answers"]
        samples = [(number, base.calibrated_exam.normalize(row["observations"]))
                   for row in load(path("pack.json"))]
        traces = path("trace.jsonl").read_text().splitlines()
        for index, ((_, rows), vector, key, line) in enumerate(
                zip(samples, encode(samples), labels, traces, strict=True), 1):
            total += 1
            trace = json.loads(line)
            role = trace["lead"]
            _, prior = predict(rows, vector, weights)
            harm = base.confirmed_loss(rows) or base.room.explicit_harm(rows) or (
                role == "alert_triage" and base.confirmed_effect(rows))
            result, reason = policy.resolve(role, rows, [], prior, trace["votes"], trace["finding"], harm)
            final = base.protect_clearance(rows, result)
            if final != trace["decision"]:
                changes.append(dict(round=number, index=index, role=role, before=trace["decision"],
                                    after=final, expected=EXPECTED[key["label"]], reason=reason))
    return dict(diagnostic=True, through=last, cases=total, changes=changes,
                regressions=sum(c["expected"] == c["before"] for c in changes),
                fixes=sum(c["expected"] == c["after"] for c in changes),
                policy=fingerprint(Path(policy.__file__)))


if __name__ == "__main__":
    checks = [replay(104, scope_clock), replay(107, read_grant)]
    with (DIRECTORY / "replay107.json").open("x") as stream:
        print(json.dumps(checks, indent=2), file=stream)
    for result in checks:
        print(result["cases"], result["fixes"], result["regressions"])
