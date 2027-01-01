"""Reconcile recorded decisions with frozen classifier scores, without new model votes."""
from collections import Counter
import json
from pathlib import Path
import sys

from . import calibrated_exam, supervised_exam, normal_exam
from .blind_series import load
from .focus_report import DIRECTORY, EXPECTED
from .recovery_training import encode
from .semantic_review import predict
from .supervisor_audit import audit, configuration


def replay(model,image,calibrated,normal=False,context=False,safety=False):
    result = audit(model,image,calibrated=calibrated,normal=normal,context=context,safety=safety)
    runner,filename,_=configuration(calibrated,normal,context,safety)
    calibrated = calibrated or normal or context or safety
    weights = load(Path(__file__).with_name(filename))
    cases=[]
    for wave in runner.WAVES:
        for name in load(DIRECTORY/f"trial{wave}-manifest.json")["batches"]:
            key=load(DIRECTORY/f"{name}-key.json")
            for row,answer in zip(load(DIRECTORY/f"{name}-pack.json"),key["answers"],strict=True):
                rows=row["observations"]
                if calibrated:
                    rows=calibrated_exam.normalize(rows)
                cases.append((row["gaps"],rows,answer["lead"],answer["label"]))
    trace = DIRECTORY/f"supervised{runner.WAVES[0]}-{runner.WAVES[-1]}.jsonl"
    totals=Counter()
    for (gaps,rows,role,label),vec,line in zip(cases,encode(cases),trace.read_text().splitlines(),strict=True):
        entry=json.loads(line)
        (owner,_),prior=predict(rows,vec,weights)
        harm=bool(supervised_exam.confirmed_loss(rows) or supervised_exam.room.explicit_harm(rows)
                  or (entry["lead"]=="alert_triage" and supervised_exam.confirmed_effect(rows)))
        votes=entry["votes"]
        finding=entry["finding"]
        if safety:
            verdict,reason=runner.safety_review.resolve(entry["lead"],rows,gaps,prior,votes,finding,harm)
        elif context:
            verdict,reason=runner.resolve(entry["lead"],rows,gaps,prior,votes,finding,harm)
        elif normal:
            verdict,reason=runner.normal_review.resolve(entry["lead"],rows,gaps,prior,votes,finding,harm)
        elif calibrated:
            verdict,reason=runner.resolve(rows,gaps,prior,votes,finding,harm)
        else:
            verdict,reason=runner.policy.reconcile(votes,finding,prior,harm=harm,blocked=bool(gaps))
        final=supervised_exam.protect_clearance(rows,verdict)
        if final != verdict:
            reason="scope_guard"
        if (entry["decision"],entry["reason"],entry["prior"])!=(final,reason,prior[0]):
            raise ValueError("Recorded rationale or prior could not be reproduced")
        classifier=(owner==role and prior[0]==label)
        joint=entry["lead"]==role and final==EXPECTED[label]
        totals.update(classifier_correct=int(classifier),team_fixed=int(joint and not classifier),
                      team_missed=int(classifier and not joint),
                      classifier_unsafe=int(label!="benign" and prior[0]=="benign"))
    result["replay"]=totals
    return result


if __name__ == "__main__":
    print(json.dumps(replay(Path(sys.argv[1]),sys.argv[2],"--calibrated" in sys.argv[3:],"--normal" in sys.argv[3:],"--context" in sys.argv[3:],"--safety" in sys.argv[3:]),indent=2))
