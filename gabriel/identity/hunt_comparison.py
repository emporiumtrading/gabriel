"""Compose a local temporal comparison from validated, already captured groups."""
from bisect import bisect_left
from collections import defaultdict
from datetime import datetime

from gabriel.identity.hunt_pivots import valid

BINDINGS = ("program", "actor")
CLASSES = frozenset("authentication network dns task file share".split())


def category(stage, row):
    if stage == "signals":
        return {
            "process_review": "flagged program",
            "process": "process",
            "file": "file",
            "network": "network",
            "registry": "registry",
            "process_access": "process access",
        }.get(row["signal"])
    if stage == "resources":
        return "resource"
    if stage == "connections":
        return "connection"
    if stage == "access":
        return {
            "explicit_credentials": "explicit credential use",
            "remote_login": "remote login",
            "share_event": "share",
        }.get(row["access"])
    if stage == "window" or stage.startswith("follow_open_"):
        kind = row.get("eventclass")
        if kind in CLASSES:
            return kind
    return None


def index_rows(receipts):
    # Deduplicate repeated projections before checking for competing matches.
    groups = defaultdict(lambda: defaultdict(dict))
    for q in receipts:
        limit = datetime.fromisoformat(q["at"].replace("Z", "+00:00")).timestamp()
        for i, row in enumerate(q["rows"], 1):
            label = category(q["stage"], row)
            if (
                not label
                or not valid(row.get("device", ""))
                or not 0 < row["starttime"] <= row["endtime"] <= limit
            ):
                continue
            for field in BINDINGS:
                if valid(row.get(field, "")):
                    key = (row["device"].lower(), row[field].lower())
                    span = row["starttime"], row["endtime"]
                    groups[label][field].setdefault((key, span), f"{q['ref']} row {i}")

    # Do not mistake table display order for event order.
    def earliest(name):
        return (
            min(start for field in groups[name].values() for _, (start, _) in field),
            name,
        )

    return {name: groups[name] for name in sorted(groups, key=earliest)}


def compare(groups, plan):
    if (
        type(plan) is not dict
        or set(plan) != {"earlier", "later", "binding", "seconds"}
        or any(type(v) is not int for v in plan.values())
    ):
        raise ValueError("invalid comparison fields")
    a, b = plan["earlier"], plan["later"]
    if a == b or not (
        0 <= a < len(groups)
        and 0 <= b < len(groups)
        and plan["binding"] in (0, 1)
        and 1 <= plan["seconds"] <= 900
    ):
        raise ValueError("invalid comparison scope")
    left, right = list(groups)[a], list(groups)[b]
    field = BINDINGS[plan["binding"]]
    if field not in groups[left] or field not in groups[right]:
        raise ValueError("missing binding")
    by_subject = defaultdict(list)
    for (key, (_, end)), ref in groups[left][field].items():
        by_subject[key].append((end, ref))
    for rows in by_subject.values():
        rows.sort()
    matched = ambiguous = unmatched = 0
    examples = []
    for (key, (start, _)), ref in groups[right][field].items():
        rows = by_subject.get(key, [])
        lo = bisect_left(rows, (start - plan["seconds"],))
        hi = bisect_left(rows, (start,))
        if hi == lo:
            unmatched += 1
        # A model-selected narrow window cannot make a competing predecessor
        # just outside that window disappear from the analyst's assessment.
        elif hi - bisect_left(rows, (start - 900,)) > 1:
            ambiguous += 1
        else:
            matched += 1
            if len(examples) < 5:
                examples.append([rows[lo][1], ref])
    return dict(
        earlier=left,
        later=right,
        field=field,
        seconds=plan["seconds"],
        matched=matched,
        ambiguous=ambiguous,
        unmatched=unmatched,
        examples=examples,
    )


def opportunities(groups, previous):
    """Check order and device coverage without inspecting label equality."""
    tried = {(item["earlier"], item["later"], item["field"]) for item in previous}
    possible = {}
    for i, (name, fields) in enumerate(groups.items()):
        for field, spans in fields.items():
            endings = defaultdict(list)
            for (device, _), (_, end) in spans:
                endings[device].append(end)
            for times in endings.values():
                times.sort()
            for j, (later, other) in enumerate(groups.items()):
                if i == j or field not in other or (name, later, field) in tried:
                    continue
                gap = 901
                for (device, _), (start, _) in other[field]:
                    times = endings.get(device, ())
                    pos = bisect_left(times, start)
                    if pos:
                        gap = min(gap, start - times[pos - 1])
                if gap <= 900:
                    possible[i, j, BINDINGS.index(field)] = gap
    return possible


def rebuild(receipts, saved):
    """Re-run every test at its original checkpoint. Never trust saved counts."""
    from gabriel.identity.hunt_reasoning import _binding

    if type(saved) is not list:
        raise ValueError("Invalid comparison history")
    results = []
    seen = set()
    last = 0
    for item in saved:
        if type(item) is not dict or set(item) != {"checkpoint", "plan", "binding"}:
            raise ValueError("Invalid saved comparison")
        size = item["checkpoint"]
        if type(size) is not int or not last <= size <= len(receipts) or size < 1:
            raise ValueError("Invalid comparison checkpoint")
        prefix = receipts[:size]
        if item["binding"] != _binding(prefix, {}):
            raise ValueError("Incorrect comparison receipts")
        groups = index_rows(prefix)
        plan = item["plan"]
        result = compare(groups, plan)
        key = plan["earlier"], plan["later"], plan["binding"]
        if opportunities(groups, []).get(key, 901) > plan["seconds"]:
            raise ValueError("Infeasible saved comparison")
        key = result["earlier"], result["later"], result["field"]
        if key in seen:
            raise ValueError("Repeated comparison")
        seen.add(key)
        results.append(dict(result, checkpoint=size))
        last = size
    return results


def freeze(receipts, results):
    from gabriel.identity.hunt_reasoning import _binding

    saved = []
    for result in results:
        size = result["checkpoint"]
        prefix = receipts[:size]
        labels = list(index_rows(prefix))
        plan = dict(
            earlier=labels.index(result["earlier"]),
            later=labels.index(result["later"]),
            binding=BINDINGS.index(result["field"]),
            seconds=result["seconds"],
        )
        saved.append(dict(checkpoint=size, plan=plan, binding=_binding(prefix, {})))
    if rebuild(receipts, saved) != results:
        raise ValueError("Comparison replay mismatch")
    return saved
