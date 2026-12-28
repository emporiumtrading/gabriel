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


def compare(groups, plan, *, outcomes=None):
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
        start_of_review = bisect_left(rows, (start - 900,))
        if outcomes is not None:
            # Keep at most two witnesses per later row. A second witness
            # invalidates uniqueness even outside the displayed examples.
            outcomes[ref] = (
                tuple(r for _, r in rows[max(start_of_review, hi - 2) : hi])
                if hi > lo
                else ()
            )
        if hi == lo:
            unmatched += 1
        # A model-selected narrow window cannot make a competing predecessor
        # just outside that window disappear from the analyst's assessment.
        elif hi - start_of_review > 1:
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


def _repeat(groups, original):
    # New evidence can change category ordering. Never reuse old numeric
    # category indexes on another checkpoint.
    names = list(groups)
    plan = dict(
        earlier=names.index(original["earlier"]),
        later=names.index(original["later"]),
        binding=BINDINGS.index(original["field"]),
        seconds=original["seconds"],
    )
    rows = {}
    result = compare(groups, plan, outcomes=rows)
    return result, rows


def reassess(receipts, originals):
    """Reconcile historical comparisons against all currently verified evidence."""
    if not originals:
        return dict(current=[], chains=[], chain_count=0)
    groups = index_rows(receipts)
    current = []
    edges = defaultdict(list)
    previous_size = None
    for original in originals:
        size = original["checkpoint"]
        if type(size) is not int or not 1 <= size <= len(receipts):
            raise ValueError("Invalid review checkpoint")
        result, latest = _repeat(groups, original)
        if size == len(receipts):
            prior, old = result, latest
        else:
            if previous_size != size:
                prefix = index_rows(receipts[:size])
                previous_size = size
            prior, old = _repeat(prefix, original)
        if dict(prior, checkpoint=size) != original:
            raise ValueError("Original comparison changed")
        changes = dict(
            withdrawn=0, resolved=0, contested=0, added=len(latest) - len(old)
        )
        samples = {name: [] for name in ("withdrawn", "contested", "resolved")}
        for ref, was in old.items():
            now = latest[ref]
            if len(was) == len(now):
                continue
            if len(was) == 1:
                change = "withdrawn"
            elif len(now) == 1:
                change = "resolved"
            else:
                change = "contested"
            changes[change] += 1
            if len(samples[change]) < 5:
                samples[change].append(
                    dict(ref=ref, change=change, before=list(was), after=list(now))
                )
        # A large batch of resolutions must not crowd out contrary evidence.
        revisions = [
            bucket[i]
            for i in range(5)
            for bucket in samples.values()
            if i < len(bucket)
        ][:5]
        current.append(
            dict(
                result,
                checkpoint=size,
                through=len(receipts),
                changes=changes,
                revisions=revisions,
            )
        )
        for ref, witnesses in latest.items():
            if len(witnesses) == 1:
                edges[result["field"], ref].append(
                    (witnesses[0], result["earlier"], result["later"])
                )
    # Join exact row references only, with an unchanged binding across both
    # comparisons. Account and program groupings can project different people.
    chains = []
    count = 0
    for (field, end), paths in edges.items():
        for middle, kind, last in paths:
            for start, first, bridge in edges.get((field, middle), ()):
                if bridge != kind:
                    continue
                count += 1
                if len(chains) < 5:
                    chains.append(
                        dict(
                            field=field,
                            stages=[first, kind, last],
                            references=[start, middle, end],
                        )
                    )
    review = dict(current=current, chains=chains, chain_count=count)
    if count:
        extended = longest_paths(receipts, edges)
        if extended["paths"]:
            review["extended"] = extended
    return review


def referrals(review):
    """Only fixed categories enter prompts. References stay in the report."""
    result = {}
    labels = {
        "withdrawn": "An earlier link now has competing predecessors. Recheck attribution.",
        "resolved": "A previously unmatched group now has one possible predecessor.",
        "contested": "A previously unmatched group now has several possible predecessors.",
    }

    def refer(field, label, refs):
        owner = {"actor": "identity_access", "program": "threat_hunting"}[field]
        for role in (owner, "incident_scoping"):
            options = result.setdefault(role, {})
            citations = options.setdefault(label, [])
            for ref in refs:
                if ref not in citations and len(citations) < 12:
                    citations.append(ref)

    for row in review.get("current", []):
        for revision in row["revisions"]:
            refer(
                row["field"],
                labels[revision["change"]],
                [revision["ref"], *revision["before"], *revision["after"]],
            )
    for path in review.get("extended", {}).get("paths", []):
        label = (
            "Several equally long routes exist. Test the alternative predecessors."
            if path["tied"]
            else "Four or more ordered groups share a label. Challenge the weakest link."
        )
        refer(path["field"], label, path["references"][:6] + path["references"][-6:])
    for chain in review.get("chains", []):
        refer(
            chain["field"],
            "Two time comparisons share an exact middle group. Test whether coincidence could explain the sequence.",
            chain["references"],
        )
    return result


def longest_paths(receipts, edges):
    """Recover one longest route per terminal row without enumerating branches."""
    times = {
        f"{q['ref']} row {i}": (row["starttime"], row["endtime"])
        for q in receipts
        for i, row in enumerate(q["rows"], 1)
        if "starttime" in row and "endtime" in row
    }
    lengths, parent, kinds = {}, {}, {}
    alternatives = set()
    internal = set()
    for node in sorted(edges, key=lambda k: (times[k[1]], k)):
        field, end = node
        for ref, first, last in sorted(edges[node]):
            prev = (field, ref)
            if times[ref][1] >= times[end][0]:
                raise ValueError("Comparison order changed")
            internal.add(prev)
            kinds[prev], kinds[node] = first, last
            length = lengths.get(prev, 1) + 1
            if length > lengths.get(node, 0):
                lengths[node] = length
                parent[node] = prev
                alternatives.discard(node)
                if prev in alternatives:
                    alternatives.add(node)
            elif length == lengths[node] and parent[node] != prev:
                alternatives.add(node)
    ends = sorted(
        (node for node in lengths if node not in internal and lengths[node] >= 4),
        key=lambda n: (-lengths[n], times[n[1]], n),
    )
    paths = []
    for end in ends[:5]:
        path = [end]
        while path[-1] in parent:
            path.append(parent[path[-1]])
        path.reverse()
        refs = [ref for _, ref in path]
        paths.append(
            dict(
                field=end[0],
                stages=[kinds[node] for node in path],
                references=refs,
                gaps=[times[b][0] - times[a][1] for a, b in zip(refs, refs[1:])],
                tied=end in alternatives,
            )
        )
    return dict(paths=paths, terminal_count=len(ends))
