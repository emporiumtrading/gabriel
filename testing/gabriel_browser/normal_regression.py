"""Counterfactual checks using retired votes only. No new blind assessment."""
from collections import Counter
from pathlib import Path
import json

from . import calibrated_exam as base, normal_review
from .blind_series import load, fingerprint
from .focus_report import DIRECTORY, EXPECTED
from .recovery_training import encode
from .retired_classifier import completed
from .semantic_review import predict


def compare():
    source=Path(__file__).with_name("candidate52.json")
    if fingerprint(source)!=base.WEIGHTS:
        raise ValueError("Classifier changed")
    classifier=load(source)
    cases=[row for wave in (56,57,58) for row in completed(wave)]
    lines=[]
    for name in ("supervised56-57.jsonl","referee58.jsonl"):
        lines.extend((DIRECTORY/name).read_text().splitlines())
    totals=Counter()
    changes=[]
    for (wave,rows,role,label),vec,line in zip(cases,encode(cases),lines,strict=True):
        result=json.loads(line)
        lead=result["lead"]
        harm=base.confirmed_loss(rows) or base.room.explicit_harm(rows) or (
            lead=="alert_triage" and base.confirmed_effect(rows))
        prior=predict(rows,vec,classifier)[1]
        if prior[0]!=result["prior"]:
            raise ValueError("Incorrect source weights")
        args=rows,[],prior,result["votes"],result["finding"],harm
        old,_=normal_review.prior.resolve(*args)
        new,reason=normal_review.resolve(lead,*args)
        before,after=[base.protect_clearance(rows,v) for v in (old,new)]
        if wave==58 and before!=result["decision"]:
            raise ValueError("Old decision mismatch")
        correct=EXPECTED[label]
        totals.update(cases=1,fixed=int(before!=correct and after==correct),
                      regressed=int(before==correct and after!=correct),
                      introduced_unsafe=int(label!="benign" and before!="benign" and after=="benign"))
        if before!=after:
            changes.append(dict(wave=wave,role=role,expected=correct,old=before,new=after,reason=reason))
    return dict(practice_only=True,totals=totals,changes=changes)


if __name__=="__main__":
    print(json.dumps(compare(),indent=2))
