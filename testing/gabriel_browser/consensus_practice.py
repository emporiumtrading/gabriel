"""Replay the original classifier and team votes to isolate the change in evidence rules."""
from collections import Counter
import json
from pathlib import Path

from . import context_trial, consensus_review, calibrated_exam
from .blind_series import load, fingerprint
from .focus_report import DIRECTORY, EXPECTED
from .recovery_training import encode
from .retired_classifier import completed
from .semantic_review import predict


def assess():
    source=Path(__file__).with_name("candidate58.json")
    if fingerprint(source)!=context_trial.WEIGHTS:
        raise ValueError("Unexpected practice weights")
    classifier=load(source)
    data=[r for w in (61,62) for r in completed(w)]
    saved=(DIRECTORY/"supervised61-62.jsonl").read_text().splitlines()
    totals=Counter()
    changes=[]
    for (wave,rows,role,label),vec,line in zip(data,encode(data),saved,strict=True):
        record=json.loads(line)
        lead=record["lead"]
        _,prior=predict(rows,vec,classifier)
        harm=bool(calibrated_exam.confirmed_loss(rows) or calibrated_exam.room.explicit_harm(rows)
                  or (lead=="alert_triage" and calibrated_exam.confirmed_effect(rows)))
        args=lead,rows,[],prior,record["votes"],record["finding"],harm
        before,after=[calibrated_exam.protect_clearance(rows,reviewer.resolve(*args)[0])
                      for reviewer in (context_trial,consensus_review)]
        if before!=record["decision"]:
            raise ValueError("Unreproducible original")
        expected=EXPECTED[label]
        totals.update(count=1,fixed=int(after==expected!=before),regression=int(before==expected!=after),
                      correct=int(after==expected),joint=int(after==expected and role==lead),
                      unsafe=int(after=="benign" and label!="benign"),missed_harm=int(label=="attack" and after!="escalate"))
        if before!=after:
            changes.append(dict(wave=wave,expected_role=role,lead=lead,expected=expected,old=before,new=after))
    return dict(practice_only=True,totals=totals,changes=changes)


if __name__=="__main__":
    print(json.dumps(assess(),indent=2))
