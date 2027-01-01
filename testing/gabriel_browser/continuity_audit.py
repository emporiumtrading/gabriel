"""Show interrupted qualification packs separately and score only eligible first attempts."""
from collections import Counter
import json
from .attempt_audit import check
from .blind_series import CHARTERS, load, normalized
from .focus_report import DIRECTORY, EXPECTED


def audit(numbers):
    seen = set()
    roles = {r: Counter() for r in CHARTERS}
    results, errors = {}, []
    for n in numbers:
        summary = check(n)
        results[n] = summary
        if not summary["complete"]:
            continue
        def path(kind):
            return DIRECTORY / f"challenge{n}-{kind}"
        for i, (sample, key, row) in enumerate(zip(
                load(path("pack.json")), load(path("key.json"))["answers"],
                load(path("receipt.json"))["results"], strict=True), 1):
            signature = normalized(sample)
            if signature in seen:
                raise ValueError("Repeated evidence")
            seen.add(signature)
            leader = key["lead"]
            correct = leader == row["lead"]
            expected = EXPECTED[key["label"]]
            matched = row["decision"] == expected
            roles[leader].update(cases=1, assigned=int(correct), decided=int(matched),
                                 disagreements=int(row["disputed"]))
            if not (correct and matched):
                errors.append(dict(round=n, case=i, expected_lead=leader,
                                   expected_outcome=expected, **row))
    eligible = sum(r["complete"] for r in results.values())
    if len(seen) != 13*eligible or any(row["cases"] != eligible for row in roles.values()):
        raise ValueError("Coverage mismatch")
    return dict(rounds=results, by_expected_role=roles, errors=errors, complete_packs=eligible)


if __name__ == "__main__":
    import sys
    last = int(sys.argv[1])
    if last not in (118, 119):
        raise ValueError("Unexpected pack")
    results = audit(range(116, last+1))
    with (DIRECTORY/f"audit116-{last}.json").open("x") as stream:
        print(json.dumps(results, indent=2), file=stream)
    print(results["rounds"], results["errors"])
