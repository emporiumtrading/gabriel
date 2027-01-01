"""Frozen role-specific confirmation trial with independent first attempts."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from . import supervised_exam as previous, incident_classroom as room, semantic_review
from .blind_series import fingerprint, freeze, load, score
from .focus_report import DIRECTORY
from .native_exam import NativeTeam, Reviewer
from .triage_facts import confirmed_loss, confirmed_effect, protect_clearance
from .service_audit import evaluate, service

WAVES = (59,60)
WEIGHTS = "cf0649561ad4ca432bb7f74f8b893f35cdf991cf0bb412d8d175d60645dc368c"
from . import normal_review, calibrated_exam, evidence_referee
from gabriel.identity import legitimate_activity


def investigate(model, rows, gaps, record):
    rows = calibrated_exam.normalize(rows)
    roles = list(room.CHARTERS)
    selected,_ = room.infer(model,"Which specialist owns the observed outcome? Use the affected control.",
                            rows,gaps,[r+" "+room.QUESTIONS[r] for r in roles])
    if selected is None:
        return None,None,None,None
    pred = semantic_review.assess(rows)
    pair = room.delegate(rows,*room.select_team(rows,roles[selected]))
    lead,peer = semantic_review.route(pair,pred)
    votes = [room.review(model,role,rows,gaps,i==1) for i,role in enumerate((lead,peer))]
    if any(v is None for v,_ in votes):
        return lead,peer,None,None
    disputed = votes[0][0]!=votes[1][0]
    choice,ref = room.infer(model,
        "What does the second observation establish about the first? Cite the decisive record. "
        "A clean reproduction or a matching approved operation is a positive explanation. "
        "Do not infer missing evidence merely because an initial observation is unusual.",
        rows,gaps,["Verified normal cause matching the event","Unresolved evidence",
                   "Actual unauthorized action or harm","Unconfirmed present danger"])
    if choice is None:
        return lead,peer,None,disputed
    finding = ("benign","abstain","escalate","urgent_inconclusive")[choice],ref
    harm = confirmed_loss(rows) or room.explicit_harm(rows) or (lead=="alert_triage" and confirmed_effect(rows))
    verdict,reason = normal_review.resolve(lead,rows,gaps,pred[1],votes,finding,harm)
    final = protect_clearance(rows,verdict)
    record(dict(lead=lead,peer=peer,votes=votes,finding=finding,prior=pred[1][0],
                reason=reason if final==verdict else "scope_guard",decision=final))
    return lead,peer,final,disputed


def seal(image):
    version = previous.seal(image)
    for path in [__file__,calibrated_exam.__file__,evidence_referee.__file__,
                 normal_review.__file__,legitimate_activity.__file__]:
        version["files"][Path(path).name]=fingerprint(Path(path))
    return version


def run(model,image):
    version = seal(image)
    for wave in WAVES:
        names = [writer+str(wave) for writer in ("delta","sparrow","oak")]
        manifest = freeze(DIRECTORY,names,model)
        manifest["runtime"] = version
        previous.write(f"trial{wave}-manifest.json",manifest)
    with TemporaryDirectory() as root, NativeTeam(image,model,root) as team, (
            DIRECTORY/"supervised59-60.jsonl").open("x") as stream:
        def record(row):
            stream.write(json.dumps(row)+"\n")
            stream.flush()
        with patch.object(previous.guarded_exam,"investigate",lambda m,r,g: investigate(m,r,g,record)):
            previous.steady_exam.run(DIRECTORY,Reviewer(model,team),WAVES)
        previous.write("supervised59-60.counts.json", team.completed)
    if seal(image)!=version:
        raise ValueError("Changed runtime")
    for wave in WAVES:
        manifest = load(DIRECTORY/f"trial{wave}-manifest.json")
        previous.write(f"trial{wave}-scores.json",score(DIRECTORY,manifest,model))
    previous.write("recovery59-60.json",dict(team=evaluate(model,WAVES),transport=service(DIRECTORY,WAVES)))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model",type=Path)
    args=parser.parse_args()
    semantic_review.FILE=Path(__file__).with_name("candidate52.json")
    if fingerprint(semantic_review.FILE)!=WEIGHTS:
        raise ValueError("Unexpected candidate")
    instructions = {role:room.GUIDANCE.get(role,semantic_review.VERIFICATION.get(role,""))+" "+lesson
                    for role,lesson in legitimate_activity.LESSONS.items()}
    with patch.dict(room.GUIDANCE,instructions):
        run(args.model,args.image)
