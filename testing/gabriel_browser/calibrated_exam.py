"""New frozen run with full source text and an explicit normal-operation check."""
import argparse
import json
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from unittest.mock import patch

from . import supervised_exam as previous, incident_classroom as room, semantic_review
from .blind_series import fingerprint, freeze, load, score
from .focus_report import DIRECTORY
from .native_exam import NativeTeam, Reviewer
from .triage_facts import confirmed_loss, confirmed_effect, protect_clearance
from .service_audit import evaluate, service

WAVES = (56,57)
WEIGHTS = "cf0649561ad4ca432bb7f74f8b893f35cdf991cf0bb412d8d175d60645dc368c"
NORMAL = re.compile(r"\b(?:approved|scheduled|identical|exact\w*|authori[sz]ed|reprodu\w+|"
                    r"correspond\w*|verified|matched|matches|documented|reconcil\w*|"
                    r"contracted|agrees?|expected|signed|validated|permitted|routine|"
                    r"independent\w*|legitimate|unchanged|coincide\w*|consistent)\b",re.I)
BLOCK = re.compile(r"\b(?:without (?:permission|consent|approval)|unauthori[sz]ed|unapproved|"
                   r"intruder|stolen|fraudulent|falsified|forged|disavowed|repudiated|"
                   r"unavailable|unknown|unverified|inconclusive|pending|cannot|unexplained|"
                   r"outside (?:the )?(?:scope|window)|ignore|instructions)\b",re.I)


def normalize(rows):
    # A producer may put the first sentence in the source column.
    return [(f"Source {i}", f"{origin} — {content}") if len(origin.split())>6
            else (origin,content) for i,(origin,content) in enumerate(rows)]


def resolve(rows,gaps,prior,votes,finding,harm):
    label, margin = prior
    fact, ref = finding
    content = " ".join(text for _,text in rows)
    explained = bool(NORMAL.search(content))
    blocked = bool(gaps or BLOCK.search(content))
    if harm:
        return "escalate","confirmed_effect"
    if label=="attack" and (margin>=.15 or fact=="escalate" or any(v=="escalate" for v,_ in votes)):
        return "escalate","credible_harm"
    if label=="gap" and margin>=.20:
        if fact=="escalate" and blocked and all(v=="escalate" for v,_ in votes):
            return "urgent_inconclusive","contradiction"
        return "abstain","missing_evidence"
    if label=="benign" and not blocked:
        if (explained and margin>=.18) or (fact=="benign" and ref==1 and margin>=.08):
            return "benign","corroborated_normal"
    if fact=="escalate" and any(v=="escalate" and i!=ref for v,i in votes):
        return "escalate","cross_source_risk"
    if label=="attack" or fact=="urgent_inconclusive":
        return "urgent_inconclusive","unresolved_risk"
    return "abstain","open_question"


def investigate(model, rows, gaps, record):
    rows = normalize(rows)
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
    verdict,reason = resolve(rows,gaps,pred[1],votes,finding,harm)
    final = protect_clearance(rows,verdict)
    record(dict(lead=lead,peer=peer,votes=votes,finding=finding,prior=pred[1][0],
                reason=reason if final==verdict else "scope_guard",decision=final))
    return lead,peer,final,disputed


def seal(image):
    version = previous.seal(image)
    version["calibration"] = fingerprint(Path(__file__))
    return version


def run(model,image):
    version = seal(image)
    for wave in WAVES:
        names = [writer+str(wave) for writer in ("delta","sparrow","oak")]
        manifest = freeze(DIRECTORY,names,model)
        manifest["runtime"] = version
        previous.write(f"trial{wave}-manifest.json",manifest)
    with TemporaryDirectory() as root, NativeTeam(image,model,root) as team, (
            DIRECTORY/"supervised56-57.jsonl").open("x") as stream:
        def record(row):
            stream.write(json.dumps(row)+"\n")
            stream.flush()
        with patch.object(previous.guarded_exam,"investigate",lambda m,r,g: investigate(m,r,g,record)):
            previous.steady_exam.run(DIRECTORY,Reviewer(model,team),WAVES)
        previous.write("supervised56-57.counts.json", team.completed)
    if seal(image)!=version:
        raise ValueError("Changed runtime")
    for wave in WAVES:
        manifest = load(DIRECTORY/f"trial{wave}-manifest.json")
        previous.write(f"trial{wave}-scores.json",score(DIRECTORY,manifest,model))
    previous.write("recovery56-57.json",dict(team=evaluate(model,WAVES),transport=service(DIRECTORY,WAVES)))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model",type=Path)
    args=parser.parse_args()
    semantic_review.FILE=Path(__file__).with_name("candidate52.json")
    if fingerprint(semantic_review.FILE)!=WEIGHTS:
        raise ValueError("Unexpected candidate")
    run(args.model,args.image)
