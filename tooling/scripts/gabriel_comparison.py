"""On-device composition, separate from deterministic Workbench replay."""
import json
import subprocess

from gabriel.identity.hunt_comparison import (
    BINDINGS,
    compare,
    index_rows,
    opportunities,
)


def design(model, receipts, check, previous=()):
    check()
    groups = index_rows(receipts)
    possible = opportunities(groups, previous)
    if not possible:
        return None
    options = "; ".join(
        f"{i} {label} bindings "
        + ",".join(str(j) for j, k in enumerate(BINDINGS) if k in fields)
        for i, (label, fields) in enumerate(groups.items())
    )
    # Previous results are local, validated aggregates. No case text or model prose.
    revised = [item for item in previous if any(item.get("changes", {}).values())]
    ordered = [item for item in previous if item not in revised] + revised
    history = "; ".join(summary(result) for result in ordered[-3:])
    prompt = (
        "Design local comparison. Choose two different categories, a shared label on the same device (0 program, 1 account), and a maximum gap of 1 to 900 seconds. "
        "Test a different relationship from prior checks. Prior results: "
        + history
        + ". Categories: "
        + options
        + ". Feasible rows (earlier index, later index, binding index, minimum seconds). Use one row's first three numbers together and set seconds between its minimum and 900: "
        + "; ".join(f"{a},{b},{field},{gap}" for (a, b, field), gap in possible.items())
    )
    if len(prompt.encode()) > 6700:
        return None
    for attempt in range(2):
        check()
        try:
            raw = subprocess.run(
                [model],
                input=prompt + "\n",
                capture_output=True,
                text=True,
                check=True,
                timeout=45,
            )
        except (subprocess.SubprocessError, OSError):
            break
        check()
        try:
            plan = json.loads(raw.stdout)
            if attempt:
                if type(plan) is not int or not 0 <= plan < len(choices):
                    raise ValueError("invalid relationship choice")
                plan = choices[plan]
            result = compare(groups, plan)
            key = plan["earlier"], plan["later"], plan["binding"]
            if possible.get(key, 901) > plan["seconds"]:
                raise ValueError("unavailable temporal comparison")
        except ValueError:
            if attempt:
                break
            # Select an entire valid tuple instead of asking the model to copy
            # four interdependent indexes again. Preserve narrow and broad tests.
            choices = [
                dict(earlier=a, later=b, binding=field, seconds=window)
                for (a, b, field), gap in possible.items()
                for window in dict.fromkeys((gap, 900))
            ]
            labels = list(groups)
            menu = "; ".join(
                f"{i}: {labels[item['earlier']]} before {labels[item['later']]} "
                f"by {BINDINGS[item['binding']]} within {item['seconds']}s"
                for i, item in enumerate(choices)
            )
            prompt = (
                "Choose a zero-based test index. Compare on the same device. "
                "Prefer a narrow window for precision or a wider one for coverage. "
                + menu
                + ". Prior results: "
                + history
            )
            if len(prompt.encode()) > 6900:
                break
            continue
        check()
        return result
    check()
    return None


def summary(result):
    changes = result.get("changes", {})
    update = ""
    if any(changes.values()):
        update = (
            f". Rechecked: {changes['withdrawn']} former matches now ambiguous, "
            f"{changes['resolved']} new unique matches to older rows, "
            f"{changes['contested']} newly ambiguous rows, {changes['added']} new rows"
        )
    return (
        f"{result['earlier']} before {result['later']} within {result['seconds']} seconds on the same device and {result['field']} label: "
        f"{result['matched']} unique predecessors, {result['ambiguous']} ambiguous, {result['unmatched']} without a match"
        + update
    )


def adjacent_tests(groups, previous):
    """Suggest untested neighbors on each device without crossing label types."""
    from collections import defaultdict

    seen = {(r["earlier"], r["later"], r["field"]) for r in previous}
    streams = defaultdict(list)
    for kind, fields in groups.items():
        for field, rows in fields.items():
            for (key, span), ref in rows.items():
                streams[field, key].append((*span, kind, ref))
    proposals = defaultdict(list)
    for (field, _), rows in streams.items():
        rows.sort()
        for left, right in zip(rows, rows[1:]):
            gap = right[0] - left[1]
            key = left[2], right[2], field
            if left[2] != right[2] and 1 <= gap <= 900 and key not in seen:
                proposals[key].append((left[3], right[3], gap))
    labels = list(groups)
    candidates = []
    for (a, b, field), pairs in sorted(proposals.items()):
        plan = dict(
            earlier=labels.index(a),
            later=labels.index(b),
            binding=BINDINGS.index(field),
            seconds=900,
        )
        witnesses = {}
        result = compare(groups, plan, outcomes=witnesses)
        gaps = [gap for left, right, gap in pairs if witnesses.get(right) == (left,)]
        if gaps:
            narrow = compare(groups, dict(plan, seconds=max(gaps)))
            candidates.append((len(gaps), narrow, result))
    return sorted(candidates, key=lambda item: -item[0])


def complete_timeline(model, receipts, previous, check, progress):
    """Let the reviewer choose additional comparisons on sealed tables only."""
    check()
    groups = index_rows(receipts)
    pending = adjacent_tests(groups, previous)
    while pending:
        check()
        progress(len(pending))
        # A compact menu fits the device context. Refill it as choices retire.
        menu = [
            (i, count, candidate)
            for i, (count, narrow, broad) in enumerate(pending[:16])
            for candidate in ([narrow, broad] if narrow != broad else [broad])
        ]
        choices = "; ".join(
            f"{i}: {r['earlier']} before {r['later']} by {r['field']}, "
            f"within {r['seconds']}s, {n} adjacent pairs, {r['ambiguous']} ambiguous groups"
            for i, (_, n, r) in enumerate(menu)
        )
        prompt = (
            "Review the saved timeline. Choose a zero-based comparison index to connect "
            "events or challenge a gap. Each pair shares a device and label, with a gap "
            "of at most fifteen minutes. Timing cannot establish causation. "
            "Prefer the measured interval for precision or the wider interval to challenge uniqueness. End only if no useful check remains. Prior checks: "
            + "; ".join(summary(r) for r in previous[-2:])
            + ". Options: "
            + choices
            + f"; {len(menu)}: end timeline review."
        )
        if len(prompt.encode()) > 6900:
            return "unavailable"
        try:
            check()
            raw = subprocess.run(
                [model],
                input=prompt + "\n",
                capture_output=True,
                text=True,
                check=True,
                timeout=45,
            )
            selected = json.loads(raw.stdout)
        except (subprocess.SubprocessError, OSError, ValueError):
            return "unavailable"
        finally:
            check()
        if type(selected) is not int or not 0 <= selected <= len(menu):
            return "unavailable"
        if selected == len(menu):
            return "deferred"
        index, _, result = menu[selected]
        pending.pop(index)
        previous.append(dict(result, checkpoint=len(receipts)))
    return "complete"
