"""Frozen independent single-round check. No promotion or repeated attempts."""
import argparse
import json
from pathlib import Path
from unittest.mock import patch

from . import calibrated_exam as base, evidence_referee as referee
from .blind_series import load, fingerprint, build
from .focus_report import DIRECTORY, EXPECTED
from .review_audit import verify_journal
from .series_report import summarize
from .native_results import validate_counts
from collections import Counter

original=base.seal


def seal(image):
    return dict(original(image),referee=fingerprint(Path(referee.__file__)),
                trial=fingerprint(Path(__file__)))


def check(model,waves):
    if waves!=(58,):
        raise ValueError("Unexpected wave")
    manifest=load(DIRECTORY/"trial58-manifest.json")
    if build(model)!=manifest["build"]:
        raise ValueError("Reviewer mismatch")
    roles=Counter()
    receipts=[]
    for name in manifest["batches"]:
        receipt=load(DIRECTORY/f"{name}-receipt.json")
        verify_journal((DIRECTORY/f"{name}-attempt.jsonl").read_text().splitlines(),receipt)
        receipts.extend(receipt["results"])
        roles.update((item["lead"],item["label"]) for item in load(DIRECTORY/f"{name}-key.json")["answers"])
    if roles!=Counter((role,label) for role in base.room.CHARTERS for label in EXPECTED):
        raise ValueError("Case imbalance")
    rows=(DIRECTORY/"referee58.jsonl").read_text().splitlines()
    conflicts=Counter()
    for line,receipt in zip(rows,receipts,strict=True):
        r=json.loads(line)
        if any(receipt[key]!=r[key] for key in ("lead","peer","decision")):
            raise ValueError("Unbound review")
        conflicts["split" if receipt["disputed"] else "agreement"]+=1
    return summarize(DIRECTORY,["trial58"])


def run(model,image):
    from tempfile import TemporaryDirectory
    from .native_exam import NativeTeam,Reviewer
    from . import steady_exam, guarded_exam
    write=base.previous.write
    manifest=base.freeze(DIRECTORY,["delta58","sparrow58","oak58"],model)
    manifest["runtime"]=seal(image)
    write("trial58-manifest.json",manifest)
    with TemporaryDirectory() as root, NativeTeam(image,model,root) as team, (
            DIRECTORY/"referee58.jsonl").open("x") as stream:
        def record(row):
            stream.write(json.dumps(row)+"\n")
            stream.flush()
        def review(m,r,g):
            return base.investigate(m,r,g,record)
        with patch.object(guarded_exam,"investigate",review), patch.object(base,"resolve",referee.resolve):
            steady_exam.run(DIRECTORY,Reviewer(model,team),(58,))
        write("referee58.counts.json",team.completed)
    if manifest["runtime"]!=seal(image):
        raise ValueError("Changed runtime")
    write("trial58-scores.json",base.score(DIRECTORY,manifest,model))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model",type=Path)
    parser.add_argument("--audit",action="store_true")
    args=parser.parse_args()
    base.semantic_review.FILE=Path(__file__).with_name("candidate52.json")
    if fingerprint(base.semantic_review.FILE)!=base.WEIGHTS:
        raise ValueError("Unexpected candidate")
    if not args.audit:
        run(args.model,args.image)
    if load(DIRECTORY/"trial58-manifest.json")["runtime"]!=seal(args.image):
        raise ValueError("Runtime changed")
    result=check(args.model,(58,))
    service=base.service(DIRECTORY,(58,))
    validate_counts(load(DIRECTORY/"referee58.counts.json"),service["requests"],39,6)
    if not args.audit:
        base.previous.write("wave58-summary.json",result)
    if load(DIRECTORY/"wave58-summary.json")!=result:
        raise ValueError("Results changed")
    print(result["totals"],result["outcomes"],service)
