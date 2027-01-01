"""Offline challenge with shuffled event order, competing groups and decoys."""
from pathlib import Path
from random import SystemRandom
import json
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from testing.gabriel_browser.late_evidence_exam import generate
from tooling.scripts.gabriel_comparison import complete_timeline
from gabriel.identity.hunt_comparison import freeze, rebuild, reassess


def run(model):
    random = SystemRandom()
    cases = []
    for binding in ("actor", "program"):
        for change in ("competing", "duplicate", "other device", "other label"):
            stages = random.sample(
                "authentication network dns task file share".split(),
                random.randint(4, 6),
            )
            cases.append((binding, change, stages))
    random.shuffle(cases)
    for binding, change, stages in cases:
        receipts = generate(stages, binding, change)
        results = []
        initial = receipts[:1]
        status = complete_timeline(
            model, initial, results, lambda: None, lambda _: None
        )
        saved = freeze(initial, results)
        before = reassess(initial, results)
        after = reassess(receipts, rebuild(receipts, saved))

        def routes(review):
            return [p["stages"] for p in review.get("extended", {}).get("paths", [])]

        remaining = stages[1:] if change == "competing" else stages
        expected = [remaining] if len(remaining) >= 4 else []
        correct = (
            status == "complete"
            and routes(before) == [stages]
            and routes(after) == expected
            and sum(c["changes"]["withdrawn"] for c in after["current"])
            == int(change == "competing")
            and after["chain_count"] == len(remaining) - 2
        )
        yield dict(
            binding=binding,
            change=change,
            expected_order=stages,
            status=status,
            comparisons=len(results),
            initial=routes(before),
            revised=routes(after),
            correct=correct,
        )


def verify_routes(receipts, field, comparisons, review):
    """Exhaustively enumerate possible paths for the tiny two-stream exam."""
    events = {
        f"{q['ref']} row {i}": row
        for q in receipts
        for i, row in enumerate(q["rows"], 1)
    }
    links = set()
    for test in comparisons:
        if test["field"] != field:
            return False
        for end, later in events.items():
            if later["eventclass"] != test["later"]:
                continue
            candidates = [
                ref
                for ref, earlier in events.items()
                if earlier["eventclass"] == test["earlier"]
                and earlier[field] == later[field]
                and earlier["device"] == later["device"]
                and 0 < later["starttime"] - earlier["endtime"] <= 900
            ]
            if len(candidates) == 1:
                ref = candidates[0]
                if later["starttime"] - events[ref]["endtime"] <= test["seconds"]:
                    links.add((ref, end))
    queue = [(r,) for r in events]
    endings = {}
    while queue:
        path = queue.pop()
        successors = [b for a, b in links if a == path[-1]]
        queue.extend(path + (b,) for b in successors)
        if not successors and len(path) >= 4:
            endings.setdefault(path[-1], []).append(path)
    reported = review.get("extended", {})
    if len(endings) != reported.get("terminal_count", 0):
        return False
    paths = reported.get("paths", [])
    if len(paths) != len(endings):
        return False
    for path in paths:
        refs = tuple(path["references"])
        routes = endings.pop(refs[-1], [])
        if refs not in routes or len(refs) != max(map(len, routes)):
            return False
        if path["tied"] != (sum(len(p) == len(refs) for p in routes) > 1):
            return False
        if path["stages"] != [events[r]["eventclass"] for r in refs]:
            return False
    return not endings


def interleaved(model):
    """A second timeline on the same host must survive a late conflict in the first."""
    import hashlib
    from uuid import uuid4

    random = SystemRandom()
    for field in ("actor", "program"):
        for position in (0, 2, 4):
            stages = random.sample(
                "authentication network dns task file share".split(), 6
            )
            other = random.sample(stages, 4)
            device = uuid4().hex
            first, second = uuid4().hex, uuid4().hex
            start = random.randint(20000, 80000)
            step = random.randint(20, 100)

            def row(label, name, offset):
                return dict(
                    eventclass=name,
                    device=device,
                    starttime=start + offset,
                    endtime=start + offset,
                    **{field: label},
                )

            def table(n, data):
                random.shuffle(data)
                return dict(
                    ref=f"Q{n}",
                    stage="window",
                    at="2026-01-01T00:00:00Z",
                    digest=hashlib.sha256(
                        json.dumps(data, sort_keys=True).encode()
                    ).hexdigest(),
                    rows=data,
                )

            initial = [
                table(
                    1,
                    [row(first, k, i * step) for i, k in enumerate(stages)]
                    + [row(second, k, i * step + 5) for i, k in enumerate(other)],
                )
            ]
            results = []
            status = complete_timeline(
                model, initial, results, lambda: None, lambda _: None
            )
            saved = freeze(initial, results)
            before = reassess(initial, results)
            receipts = initial + [
                table(2, [row(first, stages[position], position * step + 2)])
            ]
            after = reassess(receipts, rebuild(receipts, saved))

            def paths(review):
                found = []
                for path in review.get("extended", {}).get("paths", []):
                    labels = set()
                    for item in path["references"]:
                        q, i = item[1:].split(" row ")
                        labels.add(receipts[int(q) - 1]["rows"][int(i) - 1][field])
                    found.append(
                        (
                            "first"
                            if labels == {first}
                            else "second"
                            if labels == {second}
                            else "mixed",
                            path["stages"],
                        )
                    )
                return sorted(found)

            # A category chosen on the second stream can also connect two
            # non-adjacent records on the first. Check each affected test.
            expected_withdrawals = {
                (r["earlier"], r["later"])
                for r in results
                if r["earlier"] == stages[position]
                and r["later"] in stages[position + 1 :]
                and (stages.index(r["later"]) - position) * step <= r["seconds"]
            }
            withdrawals = {
                (c["earlier"], c["later"])
                for c in after["current"]
                if c["changes"]["withdrawn"]
            }
            correct = (
                status == "complete"
                and paths(before) == [("first", stages), ("second", other)]
                and ("second", other) in paths(after)
                and ("first", stages) not in paths(after)
                and verify_routes(initial, field, results, before)
                and verify_routes(receipts, field, results, after)
                and (stages[position], stages[position + 1]) in expected_withdrawals
                and withdrawals == expected_withdrawals
                and sum(c["changes"]["withdrawn"] for c in after["current"])
                == len(expected_withdrawals)
            )
            yield dict(
                binding=field,
                conflict_after_stage=position + 1,
                status=status,
                comparisons=len(results),
                expected_initial=[stages, other],
                initial=paths(before),
                revised=paths(after),
                withdrawals=sorted(withdrawals),
                expected_withdrawals=sorted(expected_withdrawals),
                tested_windows=[
                    (r["earlier"], r["later"], r["seconds"]) for r in results
                ],
                correct=correct,
            )


if __name__ == "__main__":
    scores = []
    exercise = interleaved if "--interleaved" in sys.argv else run
    for record in exercise(sys.argv[1]):
        print(json.dumps(record), flush=True)
        scores.append(record["correct"])
    print(sum(scores), "of", len(scores))
    if len(scores) != (6 if exercise is interleaved else 8) or not all(scores):
        raise SystemExit(1)
