"""Check the terminal event on its own before crediting an apparent enforcement."""
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import sys
from . import native_exam, permission_transfer
from .blind_series import fingerprint, load, validate
from .incident_classroom import infer


def present(pack, first, output, binary, image):
    rows = load(pack)
    seal, *journal, finish = [json.loads(s) for s in first.read_text().splitlines()]
    if (seal["pack"] != validate(rows) or seal["image"] != image or len(journal) != 2*len(rows)
            or finish["counts"] != {role: len(rows) for role, _, _ in permission_transfer.permission_review.QUESTIONS}):
        raise ValueError("Unbound original review")
    with output.open("x") as stream, TemporaryDirectory() as tmp, native_exam.NativeTeam(image, binary, tmp) as team:
        def write(v): print(json.dumps(v), file=stream, flush=True)
        write(dict(original=fingerprint(first), binary=fingerprint(binary), source=fingerprint(Path(__file__))))
        for i, row in enumerate(rows):
            marker, trace = journal[2*i:2*i+2]
            if marker != {"presented": i}: raise ValueError("Unbound case")
            write(marker)
            result, ref = trace["votes"][0]
            observations=[("Context","Only an outcome record is supplied."),row["observations"][ref]]
            state, citation = infer(native_exam.Reviewer(binary, team, "response_remediation"),
                    "Check the independent operational outcome.", observations, [],
                    ["completed", "prevented", "permission statement only", "uncertain"])
            if type(state) != int or state not in range(4) or citation != 1:
                raise RuntimeError("Outcome unavailable")
            write(dict(state=state, source=ref, decision=reconcile(trace, state)))
        write(dict(counts=team.completed))


def reconcile(trace, state):
    # This check can only withhold a clearance. It has no authority to issue one.
    if trace["decision"]=="benign" and trace["votes"][0][0]==1 and state!=1:
        return "gap"
    return trace["decision"]


def grade(pack, key, first, checked):
    permission_transfer.grade(pack,key,first)
    _,*original,_=[json.loads(s) for s in first.read_text().splitlines()]
    head,*checks,end=[json.loads(s) for s in checked.read_text().splitlines()]
    labels=load(key)["labels"]
    if (head["original"]!=fingerprint(first) or head["source"]!=fingerprint(Path(__file__))
            or len(original)!=len(checks) or end["counts"]!={"response_remediation":len(labels)}):
        raise ValueError("Independent check differs from original")
    outcomes=Counter()
    for i,label in enumerate(labels):
        marker,verdict=checks[2*i:2*i+2]
        trace=original[2*i+1]
        if (marker!={"presented":i} or verdict["source"]!=trace["votes"][0][1]
                or verdict["state"] not in range(4) or verdict["decision"]!=reconcile(trace,verdict["state"])):
            raise ValueError("Unbound decision")
        outcomes[f"{label} -> {verdict['decision']}"]+=1
    return dict(cases=len(labels),outcomes=outcomes,calls=4*len(labels),journal=fingerprint(checked))


if __name__=="__main__":
    if sys.argv[1]=="present":
        present(*(Path(s) for s in sys.argv[2:6]),sys.argv[6])
    elif sys.argv[1]=="grade":
        print(json.dumps(grade(*(Path(s) for s in sys.argv[2:6])),indent=2))
    else:
        raise ValueError("Expected present or grade")
