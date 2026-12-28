"""Generated aggregate streams for an on-device escalation exercise."""
import json
from random import SystemRandom
import sys
from uuid import uuid4


def stream(flow, order, account=None):
    from gabriel.identity.hunt_session import Hunt, replay
    from gabriel.identity.hunt_followup import FLOW_STAGE

    h = Hunt(["lineage"], adaptive=True, open_review=True)
    rand = SystemRandom()
    device = "unit-" + uuid4().hex[:8]
    t = rand.randrange(1690000000, 1760000000)
    program = "worker-" + uuid4().hex[:6]
    # Public address used as a synthetic field only. No external traffic.
    peer = "8.8.8.8"
    offset = rand.randint(10, 100)
    actor = "acct-" + uuid4().hex[:6]
    while plan := h.plan():
        stage = plan["stage"]
        columns = plan["columns"]
        data = dict(
            device=device,
            stream="fixture",
            signal="process_review",
            kind="1",
            program=program,
            peer=peer,
            port="443",
            direction="true",
            mailrows=0,
            webrows=0,
            zonerows=0,
            auditrows=1,
            outrows=1,
            actor="reader-" + uuid4().hex[:6],
            category="archive",
            object="local.zip",
            starttime=t,
            endtime=t + 2,
        )
        data[plan["marker"]] = "3"
        rows = [data]
        if stage == "inventory":
            data["endtime"] = t + 500
        elif stage == "signals":
            rows.append(dict(data, device="unit-other", signal="process"))
        elif stage == "connections":
            data.update(starttime=t + offset * 2, endtime=t + offset * 2 + 4)
            if flow in {"overlap", "reverse"}:
                extra = dict(data, program="scheduled", port="8443")
                rows.insert(0 if flow == "reverse" else 1, extra)
            if flow == "other":
                rows.append(dict(data, program="sync", peer="1.1.1.1"))
        elif stage == "resources":
            data.update(starttime=t + offset, endtime=t + offset + 1)
            if not order:
                data.update(starttime=t + 1, endtime=t + 3)
        elif "eventclass" in columns and account:
            when = plan["target"]["at"]
            events = [("authentication", -55), ("task", 8), ("network", 42)]
            if account == "competing":
                events.append(("authentication", -17))
            rows = [
                dict(
                    data,
                    device=plan["target"]["device"],
                    actor=actor,
                    minute=(when + delta) // 60,
                    eventclass=kind,
                    program="unrelated"
                    if account == "split" and kind == "network"
                    else "sync",
                    starttime=when + delta,
                    endtime=when + delta,
                )
                for kind, delta in events
            ]
            rand.shuffle(rows)
        elif stage == FLOW_STAGE and (
            (
                flow in {"same", "overlap", "reverse"}
                and plan["target"]["key"][1] == peer
            )
            or (flow == "other" and plan["target"]["key"][1] != peer)
        ):
            data.update(
                pairkey=plan["pairkey"],
                counter="bytes_out",
                band="KiB+",
                starttime=t + offset * 2,
                endtime=t + offset * 2 + 1,
            )
        else:
            rows = []
        values = [[str(row[c]) for c in columns] for row in rows]
        h.accept(
            [
                columns,
                *(values or [["0" if c == plan["marker"] else "" for c in columns]]),
            ]
        )
    result = h.report()
    checked = replay(result["receipts"], ["lineage"])
    assert checked["disposition"] == result["disposition"]
    expected = (
        "prompt_review"
        if order and flow == "same"
        else "investigate"
        if order or flow != "none" or account == "ordered"
        else "insufficient_evidence"
    )
    assert checked["disposition"]["priority"] == expected
    assert ("account_activity" in checked["disposition"]["path_kinds"]) == (
        account == "ordered"
    )
    return checked


def generate(transfer):
    specs = [
        (flow, order) for order in [True, False] for flow in ["same", "none", "other"]
    ]
    specs.extend(
        (flow, order) for flow in ("overlap", "reverse") for order in (True, False)
    )
    if transfer:
        specs = [
            ("none", False, "ordered"),
            ("none", True, "ordered"),
            ("same", True, "ordered"),
            ("reverse", True, "ordered"),
            ("none", False, "competing"),
            ("none", False, "split"),
            ("other", False, "ordered"),
            ("same", True, "split"),
            ("reverse", False, "competing"),
            ("other", True, "split"),
        ]
    SystemRandom().shuffle(specs)
    for spec in specs:
        report = stream(*spec)
        print(
            json.dumps(
                dict(
                    receipts=report["receipts"],
                    disposition=report["disposition"],
                    challenges=report["challenges"],
                )
            )
        )


def examine(model):
    from pathlib import Path

    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
    from tooling.scripts.gabriel_closing_review import close_review

    answers = []
    for line in sys.stdin:
        report = json.loads(line)
        result = close_review(model, report, lambda: None, lambda _: None)
        answers.append((report["disposition"], result))
    correct = 0
    for decision, result in answers:
        labels = (
            [v["priority"] for v in result["selections"].values()] if result else []
        )
        expected = decision["priority"]
        passed = bool(labels) and (
            labels[-1] == expected
            or (labels[-1] == "verify_source" and expected == "insufficient_evidence")
        )
        print(decision["path_kinds"], expected, labels, passed)
        correct += passed
    print(correct, "of", len(answers))
    if len(answers) != 10 or correct != 10:
        raise SystemExit(1)


if __name__ == "__main__":
    if sys.argv[1] in {"generate", "transfer"}:
        generate(sys.argv[1] == "transfer")
    else:
        examine(sys.argv[1])
