"""Reconstruct reported parent-child relationships without inferring compromise."""
from collections import defaultdict
from datetime import datetime

# Fixed guidance is also the allowlist for the local supervisor.
GUIDANCE = {
    "disputed": (
        "dfir_evidence",
        "Trace records conflict. Verify span ownership, clocks and parent records before linking systems.",
    ),
    "incomplete": (
        "telemetry_health",
        "Trace evidence is incomplete. Retrieve missing spans or review collection coverage.",
    ),
    "interrupted": (
        "threat_hunting",
        "A reported trace contains a failure or block. Check for independent retries before assessing impact.",
    ),
    "identity_change": (
        "identity_access",
        "Accounts differ across a trace. Check approved service delegation and verify who initiated each operation.",
    ),
    "linked": (
        "incident_scoping",
        "Verify the reported cross-system path against expected service dependencies and independent records.",
    ),
    "local": (
        "incident_scoping",
        "Only one system is represented. Look for explicitly linked downstream records.",
    ),
}


def assess(samples):
    traces = defaultdict(list)
    gaps = []
    scoped = defaultdict(list)
    labels = defaultdict(dict)
    for sample in samples:
        if sample.get("span_gap") or sample.get("span_evicted"):
            gaps.append(sample["evidence"])
        for trace in sample.get("incomplete_traces", ()):
            scoped[trace].append(sample["evidence"])
        for event in sample.get("reported_events", ()):
            for field, value in (("host", event["entity"]), *event["subjects"].items()):
                if field in {"host", "account", "program"}:
                    labels[field].setdefault(
                        value, f"{field.title()} {len(labels[field])+1}"
                    )
            subjects = event["subjects"]
            if "span_id" in subjects:
                traces[subjects["trace_id"]].append((event, sample["evidence"]))
    results = [
        reconstruct(rows, labels, gaps + scoped.get(trace, []))
        for trace, rows in traces.items()
    ]
    for trace, refs in scoped.items():
        if trace not in traces:
            results.append(finding("incomplete", refs + gaps))
    if gaps and not results:
        results.append(finding("incomplete", gaps))
    return sorted(results, key=lambda group: list(GUIDANCE).index(group["state"]))


def finding(state, refs, steps=()):
    owner, summary = GUIDANCE[state]
    return dict(
        state=state,
        owner=owner,
        summary=summary,
        evidence=list(dict.fromkeys(refs)),
        steps=list(steps),
    )


def reconstruct(rows, labels, gaps):
    refs = [ref for _, ref in rows]
    if gaps:
        return finding("incomplete", refs + gaps)
    nodes = {}
    witnesses = defaultdict(list)
    times = {}
    for event, ref in rows:
        key = event["subjects"]["span_id"]
        if nodes.setdefault(key, event) != event:
            return finding("disputed", refs)
        witnesses[key].append(ref)
        times[key] = datetime.fromisoformat(event["time"].replace("Z", "+00:00"))
    # Strictly increasing clocks on each edge rule out cycles. Siblings
    # can share a timestamp and never acquire edges through display order.
    roots = 0
    missing = False
    changed = False
    failed = {"blocked", "failure"}
    for key, event in nodes.items():
        parent = event["subjects"].get("parent_span_id")
        if parent is None:
            roots += 1
        elif parent not in nodes:
            missing = True
        else:
            previous = nodes[parent]
            if times[parent] >= times[key] or previous["outcome"] in failed:
                return finding("disputed", refs)
            actor = event["subjects"].get("account")
            prior = previous["subjects"].get("account")
            if actor and prior and actor != prior:
                changed = True
    if roots > 1 or (max(times.values()) - min(times.values())).total_seconds() > 900:
        return finding("disputed", refs)
    if missing or not roots or len(nodes) > 64:
        return finding("incomplete", refs)
    if len({e["entity"] for e in nodes.values()}) < 2:
        return finding("local", refs)
    order = sorted(nodes, key=lambda key: (times[key], key))
    index = {key: i for i, key in enumerate(order, 1)}
    steps = []
    for key in order:
        event = nodes[key]
        subjects = event["subjects"]
        scope = [labels["host"][event["entity"]]]
        scope.extend(
            labels[k][subjects[k]] for k in ("account", "program") if k in subjects
        )
        steps.append(
            dict(
                number=index[key],
                parent=index.get(subjects.get("parent_span_id")),
                scope=", ".join(scope),
                time=event["time"],
                category=event["category"],
                outcome=event["outcome"],
                evidence=list(dict.fromkeys(witnesses[key])),
            )
        )
    for step in steps:
        parent = "start" if step["parent"] is None else f'from step {step["parent"]}'
        step[
            "description"
        ] = f'{step["number"]}. {parent} · {step["scope"]} · {step["time"]} · {step["category"]} ({step["outcome"]})'
    state = (
        "interrupted"
        if any(e["outcome"] in failed for e in nodes.values())
        else "identity_change"
        if changed
        else "linked"
    )
    result = finding(state, refs, steps)
    if changed and state == "interrupted":
        result["summary"] += " " + GUIDANCE["identity_change"][1]
    return result


def questions(groups):
    for group in groups:
        yield dict(
            owner=group["owner"],
            state="gap" if group["state"] == "incomplete" else "check_scope",
            summary=group["summary"],
            evidence=group["evidence"],
        )
