"""Offline grouped observations. Exercise correlation, closing votes and citation replay."""
import json
from hashlib import sha256
from random import Random
import sys

from gabriel.identity.hunt_brief import restore, citation
from gabriel.identity.hunt_challenges import sequence_review, disposition
from gabriel.identity.hunt_followup import flow_result, check_flow_rows
from tooling.scripts.gabriel_closing_review import close_review


def build(rng, condition, counter):
    base = rng.randrange(1700000000, 1780000000)
    device = f"station-{rng.randrange(1000000)}"
    program = f"client-{rng.randrange(1000000)}"
    gap = rng.randrange(7, 90)

    def event(offset, **data):
        return dict(device=device, program=program, starttime=base + offset,
                    endtime=base + offset + 3, **data)

    first = event(0, signal="process_review")
    middle = event(3 if condition == "tie" else gap, category="user_file")
    if condition == "split":
        middle["device"] += "-other"
    last = event(2 * gap, direction="false" if condition == "inbound" else "true",
                 peer="service.invalid")
    other = dict(last, program="routine", peer="service.invalid" if counter == "shared" else "other.invalid")
    connections = [last, other]
    rng.shuffle(connections)
    receipts = []

    def add(stage, rows):
        ref = f"Q{len(receipts)+1}"
        receipts.append(dict(ref=ref, stage=stage, rows=rows, at=base,
                             digest=sha256(json.dumps(rows).encode()).hexdigest()))
        return ref

    add("signals", [first])
    add("resources", [middle])
    add("connections", connections)
    checks = [sequence_review({r["stage"]: r for r in receipts}, lambda _: False)]
    if counter != "absent":
        selected = other if counter == "separate" else last
        source = f"Q3 row {connections.index(selected)+1}"
        competing = []
        if counter == "shared":
            competing.append((f"Q3 row {connections.index(other)+1}", other["starttime"], other["endtime"]))
        target = dict(source=source, competing=competing,
                      key=(device, selected["peer"], selected["starttime"], selected["endtime"]),
                      request=dict(evidence=["Q3"], question="Is there a matching outbound counter?"))
        key = sha256((device + "~" + selected["peer"]).encode()).hexdigest()
        rows = [dict(device=device, pairkey=key, starttime=selected["starttime"],
                     endtime=selected["endtime"], count=2, band="KiB+", counter="bytes_out")]
        check_flow_rows(dict(target=target, pairkey=key), rows)
        checks.append(flow_result(target, rows, add("counter", rows)))
    return dict(receipts=receipts, challenges=checks,
                disposition=disposition(checks, incomplete=rng.choice([True, False])))


def run(model, seed):
    rng = Random(seed)
    scenarios = [(a, b) for a in ("ordered", "tie", "split", "inbound")
                 for b in ("unique", "shared", "absent", "separate")]
    rng.shuffle(scenarios)
    failures = 0
    for condition, counter in scenarios:
        report = build(rng, condition, counter)
        expected = ("prompt_review" if condition == "ordered" and counter == "unique"
                    else "investigate" if condition == "ordered" or counter != "absent"
                    else "insufficient_evidence")
        assert report["disposition"]["priority"] == expected
        result = close_review(model, report, lambda: None, lambda _: None)
        votes = {}
        if result:
            assert restore(report, result["saved"]) == result
            for role, row in result["selections"].items():
                assert row["references"] and all(citation(report, ref) for ref in row["references"])
                votes[role] = row["priority"]
        passed = votes.get("decision") == expected
        print(json.dumps(dict(condition=condition, counter=counter, expected=expected,
                              votes=votes, passed=passed)), flush=True)
        failures += not passed
    return failures


if __name__ == "__main__":
    sys.exit(bool(run(sys.argv[1], int(sys.argv[2]))))
