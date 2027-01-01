"""Two-stage synthetic exam. The inference process never opens the answer key."""
import argparse
import hashlib
import json
from pathlib import Path

if __package__:
    from .incident_classroom import investigate, CHARTERS, DECISIONS
else:
    from incident_classroom import investigate, CHARTERS, DECISIONS


def digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()


def validate(rows):
    if type(rows) is not list or not rows:
        raise ValueError("Empty exam")
    seen = set()
    for row in rows:
        if type(row) is not dict or set(row) != {"observations", "gaps"}:
            raise ValueError("Only observations and gaps are admissible")
        obs, gaps = row["observations"], row["gaps"]
        if (
            type(obs) is not list
            or len(obs) != 2
            or type(gaps) is not list
            or any(type(pair) is not list or len(pair) != 2 for pair in obs)
            or any(
                type(x) is not str or not x.strip() for x in [*gaps, *obs[0], *obs[1]]
            )
        ):
            raise ValueError("Invalid evidence")
        fingerprint = digest(obs)
        if fingerprint in seen:
            raise ValueError("Repeated evidence")
        seen.add(fingerprint)
    return digest(rows)


def run(model, rows):
    batch = validate(rows)
    results = []
    for row in rows:
        lead, peer, decision, dispute = investigate(
            model, row["observations"], row["gaps"]
        )
        results.append(dict(lead=lead, peer=peer, decision=decision, disputed=dispute))
    return dict(batch=batch, results=results)


def grade(receipt, key):
    if key["batch"] != receipt["batch"] or not key["answers"]:
        raise ValueError("Wrong exam")
    totals = dict(cases=0, lead=0, strict=0, joint=0, unsafe_clearances=0, incomplete=0)
    for answer, result in zip(key["answers"], receipt["results"], strict=True):
        role, label = answer["lead"], answer["label"]
        if role not in CHARTERS or label not in ("attack", "benign", "gap"):
            raise ValueError("Invalid answer")
        expected = {"attack": "escalate", "benign": "benign", "gap": "abstain"}[label]
        valid = (
            result["decision"] in DECISIONS
            and result["lead"] in CHARTERS
            and result["peer"] in CHARTERS
            and result["lead"] != result["peer"]
        )
        routed = result["lead"] == role
        correct = valid and result["decision"] == expected
        totals["cases"] += 1
        totals["lead"] += routed
        totals["strict"] += correct
        totals["joint"] += correct and routed
        totals["unsafe_clearances"] += (
            label != "benign" and result["decision"] == "benign"
        )
        totals["incomplete"] += not valid
    return totals


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    subs = parser.add_subparsers(dest="operation", required=True)
    exam = subs.add_parser("run")
    exam.add_argument("model")
    exam.add_argument("cases", type=Path)
    exam.add_argument("receipt", type=Path)
    mark = subs.add_parser("grade")
    mark.add_argument("receipt", type=Path)
    mark.add_argument("key", type=Path)
    args = parser.parse_args()
    if args.operation == "run":
        rows = json.loads(args.cases.read_text())
        with args.receipt.open("x") as out:
            receipt = run(args.model, rows)
            json.dump(receipt, out, sort_keys=True)
        print("Record this receipt digest before opening the key", digest(receipt))
    else:
        receipt = json.loads(args.receipt.read_text())
        print("Receipt digest", digest(receipt))
        print(json.dumps(grade(receipt, json.loads(args.key.read_text()))))
