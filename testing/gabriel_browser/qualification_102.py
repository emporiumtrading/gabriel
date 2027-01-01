"""Verify closed first attempts, preserving supervisor and peer disagreement."""
from collections import Counter
import json

from .attempt_audit import check
from .blind_series import CHARTERS, load, normalized
from .focus_report import DIRECTORY, EXPECTED


def audit(last=102, first=100):
    if (first, last) not in ((100, 102), (100, 104), (105, 107), (105, 109), (105, 111), (105, 113), (105, 115), (116, 118)):
        raise ValueError("Unsupported cohort")
    seen, results, mismatches = set(), {}, []
    roles = {role: Counter() for role in CHARTERS}
    for n in range(first, last + 1):
        result = check(n)
        if not result["complete"]:
            raise ValueError("Unfinished assessment")
        results[n] = result
        def path(suffix):
            return DIRECTORY / f"challenge{n}-{suffix}"
        pack = load(path("pack.json"))
        answers = load(path("key.json"))["answers"]
        traces = path("trace.jsonl").read_text().splitlines()
        for i, (sample, key, line) in enumerate(zip(pack, answers, traces, strict=True), 1):
            signature = normalized(sample)
            if signature in seen:
                raise ValueError("Repeated evidence")
            seen.add(signature)
            trace = json.loads(line)
            lead = key["lead"]
            correct = lead == trace["lead"]
            outcome = EXPECTED[key["label"]]
            matched = trace["decision"] == outcome
            roles[lead].update(cases=1, assigned=int(correct), decided=int(matched),
                               joint=int(correct and matched),
                               disagreements=int(trace["votes"][0][0] != trace["votes"][1][0]))
            if not (correct and matched):
                mismatches.append(dict(round=n, case=i, expected_lead=lead,
                    expected_outcome=outcome, **trace))
    if len(seen) != 13 * (last - first + 1) or any(row["cases"] != last - first + 1 for row in roles.values()):
        raise ValueError("Unexpected coverage")
    return dict(rounds=results, by_expected_role=roles, errors=mismatches)


if __name__ == "__main__":
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument("--last", choices=(102,104,107,109,111,113,115,118), type=int, default=102)
    last = parser.parse_args().last
    first = 116 if last == 118 else 105 if last >= 107 else 100
    report = audit(last, first)
    with (DIRECTORY / f"audit{first}-{last}.json").open("x") as output:
        print(json.dumps(report, indent=2), file=output)
    print(report["errors"])
