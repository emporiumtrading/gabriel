"""Compare the new reviewer against retired votes. Never infer new peer votes."""
import json
from collections import Counter
from pathlib import Path

from . import followup_audit as audit, control_review
from .focus_report import DIRECTORY, EXPECTED
from .blind_series import load
from .semantic_review import predict
from .recovery_training import encode


def replay(policy=control_review, numbers=range(70,75)):
    counts = Counter()
    for n in numbers:
        audit.check(n)
        name = f"challenge{n}"
        pack = load(DIRECTORY/f"{name}-pack.json")
        key = load(DIRECTORY/f"{name}-key.json")["answers"]
        trace = (DIRECTORY/f"{name}-trace.jsonl").read_text().splitlines()
        base = audit.exam.trial.base
        classifier = load(Path(__file__).with_name("candidate69.json"))
        rows = [(None, base.calibrated_exam.normalize(r["observations"])) for r in pack]
        for (_, obs), vector, expected, line in zip(rows, encode(rows), key, trace, strict=True):
            item = json.loads(line)
            lead = item["lead"]
            prior = predict(obs, vector, classifier)
            # Assess the recorded pair, since the model's pre-routing choice
            # is not present in older receipts.
            suggested, _ = policy.route((lead,item["peer"]), prior, obs)
            harm = base.confirmed_loss(obs) or base.room.explicit_harm(obs) or (
                lead=="alert_triage" and base.confirmed_effect(obs))
            verdict, _ = policy.resolve(lead, obs, [], prior[1], item["votes"], item["finding"], harm)
            final = base.protect_clearance(obs, verdict)
            target = EXPECTED[expected["label"]]
            counts.update(cases=1, decision_correct=int(final==target),
                          fixed=int(final==target!=item["decision"]),
                          regression=int(final!=target==item["decision"]),
                          suggested_lead=int(suggested==expected["lead"]),
                          original_lead=int(lead==expected["lead"]),
                          reassignment_regression=int(lead==expected["lead"]!=suggested),
                          unsafe=int(final=="benign" and target!="benign"))
    return {"practice_only": True, "counts": counts}


if __name__ == "__main__":
    print(json.dumps(replay(), indent=2))
