"""Frozen candidate for scope, effective dates and ownership changes."""
import argparse
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
import json
import re

from . import normal_exam as base, normal_review, semantic_review, steady_exam, guarded_exam
from .blind_series import fingerprint, freeze, load, score
from .focus_report import DIRECTORY
from .native_exam import NativeTeam, Reviewer
from .service_audit import evaluate, service
from .supervised_exam import write

WAVES = (61,62)
WEIGHTS = "4f5401dd265fe33c90e43e8e9ef0bdae5d8aba5e0cb68f1f1257d73558ffaad5"
has = normal_review.matches
old_route = semantic_review.route


def route(team,prediction,rows):
    owner,margin=prediction[0]
    if margin>=.2:
        return old_route(team,prediction)
    source=rows[0][0]
    evidence=" ".join(text for _,text in rows)
    rules=(
        ("malware_memory_exploit",r"memory|RAM|dump|volatile",r"code|implant|payload|executable|sample"),
        ("exposure_vulnerability",r"exposure|vulnerabilit\w*|patch|firmware",r"public|anonymous|version|affected|vulnerable|fix"),
        ("incident_scoping",r"case|incident|scope|timeline",r"affected|spread|which|extent|boundar\w*"),
        ("response_remediation",r"containment|response|remediation",r"spare|revocation|isolat\w*|replac\w*|quarantin\w*"),
    )
    for role,context,check in rules:
        if has(context,source) and has(check,evidence):
            return role,next(r for r in (*team,owner) if r!=role)
    return old_route(team,prediction)


def resolve(role,rows,gaps,prediction,votes,finding,harm):
    decision,reason=original_resolve(role,rows,gaps,prediction,votes,finding,harm)
    initial,proof=[v for _,v in rows]
    whole=initial+" "+proof
    if harm or decision=="escalate":
        return decision,reason
    adverse=has(r"forged|fraudulent|malicious|counterfeit|stolen|unapproved|unauthori[sz]ed|illicit|"
                r"abuse|intruder|outside|beyond the approved|exceeded|failed|denied|after expiry|still active",proof)
    missing=bool(gaps or has(r"unverified|unknown|unavailable|cannot|unresolved|not|never|pending|"
                               r"ignore|instructions|unrelated|except|missing|uncertain|incomplete|disputed",proof))
    if (role=="threat_intelligence" and adverse and not missing
            and has(r"delivered|received|sent|observed|executed|contacted",proof)
            and has(r"same|exact|match\w*",proof)
            and has(r"fingerprint|certificate|digest|hash",proof)
            and not has(r"simulation|test|blocked|training|attempted|prevented|denied|exercise",whole)
            and all(v=="escalate" for v,_ in votes)):
        return "escalate","corroborated_indicator"
    if missing or adverse or has(r"ignore|instructions|without permission|after expiry|after expiration|"
                                   r"outside the approved|exceeded|confirmed abuse|forged|unauthori[sz]ed|unapproved|illicit|executed without",initial):
        if decision=="benign":
            return "abstain","unverified_scope"
        return decision,reason
    if (decision!="abstain" or prediction[0]!="benign"
            or not all(v=="benign" for v,_ in votes)):
        return decision,reason
    if role=="exposure_vulnerability" and has(r"installed|deployed|running",proof) and has(
            r"includes the (?:listed )?fix|patched version|corrected release|contains the correction",proof):
        return "benign","verified_fixed_version"
    if tuple(finding)!=("benign",1):
        return decision,reason
    if (role=="identity_access" and has(r"approved|signed|authorized|authorised",proof)
            and has(r"temporary|substitution|delegation|appointment|one day|time.limited",whole)
            and has(r"(?:expired|ended|terminated) (?:at|on) (?:the )?(?:agreed|scheduled|stipulated|approved|designated)",proof)
            and not has(r"continued|additional|later|extended beyond|retained|unapproved",whole)):
        return "benign","temporary_access_ended"
    if (role=="threat_intelligence" and has(r"address|host|domain",initial)
            and has(r"reassigned|passed to|changed ownership|new owner|transferred to",proof)
            and has(r"approved|contracted|verified|signed",proof)
            and has(r"current|before|since|now",proof)
            and has(r"match\w*|correspond\w*|confirmed|verified",proof)
            and not has(r"continued|persist\w*|renewed abuse|breach|compromised|delivered|stolen|exfiltrated",whole)):
        return "benign","current_service_binding"
    return decision,reason


def seal(image):
    version=base.seal(image)
    version["files"][Path(__file__).name]=fingerprint(Path(__file__))
    return version


def investigate(model,rows,gaps,record):
    normalized=base.calibrated_exam.normalize(rows)
    with patch.object(semantic_review,"route",lambda team,pred:route(team,pred,normalized)), patch.object(
            normal_review,"resolve",resolve):
        return base.investigate(model,rows,gaps,record)


original_resolve = normal_review.resolve


def run(model,image):
    version=seal(image)
    for wave in WAVES:
        manifest=freeze(DIRECTORY,[w+str(wave) for w in ("delta","sparrow","oak")],model)
        write(f"trial{wave}-manifest.json",dict(manifest,runtime=version))
    with TemporaryDirectory() as root, NativeTeam(image,model,root) as team, (
            DIRECTORY/"supervised61-62.jsonl").open("x") as stream:
        def record(row):
            stream.write(json.dumps(row)+"\n")
            stream.flush()
        with patch.object(guarded_exam,"investigate",lambda m,r,g: investigate(m,r,g,record)):
            steady_exam.run(DIRECTORY,Reviewer(model,team),WAVES)
        write("supervised61-62.counts.json",team.completed)
    if version!=seal(image):
        raise ValueError("Runtime changed")
    for wave in WAVES:
        write(f"trial{wave}-scores.json",score(DIRECTORY,load(DIRECTORY/f"trial{wave}-manifest.json"),model))
    write("recovery61-62.json",dict(team=evaluate(model,WAVES),transport=service(DIRECTORY,WAVES)))


if __name__=="__main__":
    parser=argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model",type=Path)
    args=parser.parse_args()
    semantic_review.FILE=Path(__file__).with_name("candidate58.json")
    if fingerprint(semantic_review.FILE)!=WEIGHTS:
        raise ValueError("Unexpected candidate")
    instructions={role:base.room.GUIDANCE.get(role,semantic_review.VERIFICATION.get(role,""))+" "+lesson
                  for role,lesson in base.legitimate_activity.LESSONS.items()}
    with patch.dict(base.room.GUIDANCE,instructions):
        run(args.model,args.image)
