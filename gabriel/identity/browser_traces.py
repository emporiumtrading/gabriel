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
    "extended": (
        "telemetry_health",
        "Reported spans extend beyond 15 minutes. Check collection continuity, clocks and trace ID reuse. "
        "The parent references below are provisional.",
    ),
    "mixed_outcomes": (
        "threat_hunting",
        "Related branches report both failure and success. Compare operation identifiers and targets to distinguish a retry from separate work. Verify the successful branch independently.",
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


REVIEW_TASKS = {
    "extended": "Check sensor intervals, feed interruptions and missing logs over a long-running job",
    "incomplete": "Check collector health and event delivery for missing spans",
    "disputed": "Resolve conflicting records by checking original acquisition integrity and provenance",
    "linked": "Determine incident boundaries and the order of events on impacted systems",
    "local": "Establish incident boundaries and identify any other impacted systems",
    "identity_change": "Verify delegation grants and authorization records for the new principal",
    "interrupted": "Hunt for recurrence after a failed attempt using independent behavioral observations",
    "mixed_outcomes": "Compare the observed behavior with a normal baseline and hunt for recurrence across independent sources",
}


def assess(samples, *, deliveries=()):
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
    results = []
    network = defaultdict(list)
    for trace, rows in traces.items():
        results.append(reconstruct(rows, labels, gaps + scoped.get(trace, []), network))
    for trace, refs in scoped.items():
        if trace not in traces:
            results.append(finding("incomplete", refs + gaps))
    if gaps and not results:
        results.append(finding("incomplete", gaps))
    results.sort(key=lambda group: list(GUIDANCE).index(group["state"]))
    if network and deliveries:
        correlate(samples, network, results[:16], deliveries[:32])
    return results


def correlate(samples, network, traces, deliveries):
    """Attach a review lead only to a unique observed operation and transfer."""
    from gabriel.identity.browser_delivery import records_for

    # Include even disputed and unpublished sender claims in collision checks.
    def identity(row):
        return row["subjects"].get("trace_id"), row.get("entity"), row["time"]

    senders = defaultdict(set)
    for sample in samples:
        for row in sample.get("transfers", ()):
            if row["role"] == "sender":
                senders[identity(row)].add(row["key"])

    for group in deliveries:
        if group["state"] != "reported_delivery":
            continue
        rows = [row for row in records_for(group, samples) if row["role"] == "sender"]
        keys = {identity(row) for row in rows}
        accounts = {row["subjects"].get("account") for row in rows}
        if len(keys) != 1 or len(accounts) != 1 or None in accounts:
            continue
        key = keys.pop()
        matches = network.get(key, ())
        if len(matches) != 1 or len(senders[key]) != 1:
            continue
        account, step = matches[0]
        if account not in accounts or step["outcome"] != "success":
            continue
        for number, trace in enumerate(traces, 1):
            if not any(s is step for s in trace["steps"]):
                continue
            path = [step]
            while path[-1]["parent"]:
                path.append(trace["steps"][path[-1]["parent"] - 1])
            path.reverse()
            refs = [ref for s in path for ref in s["evidence"]]
            group["trace_lead"] = dict(
                trace=number,
                steps=[s["number"] for s in path],
                evidence=list(
                    dict.fromkeys(
                        refs + group["sides"]["sender"] + group["sides"]["receiver"]
                    )
                ),
                summary=f"Trace {number}, path "
                + " → ".join(str(s["number"]) for s in path)
                + ". The sender matches one successful network step by trace, host, account and time. "
                "Check operation identifiers and the destination to distinguish related activity from concurrent work. "
                "This match does not establish cause or data loss.",
            )
            break


def finding(state, refs, steps=()):
    owner, summary = GUIDANCE[state]
    return dict(
        state=state,
        owner=owner,
        summary=summary,
        evidence=list(dict.fromkeys(refs)),
        steps=list(steps),
    )


def reconstruct(rows, labels, gaps, network=None):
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
    changes = []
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
                changes.append((parent, key))
    if roots > 1:
        return finding("disputed", refs)
    if missing or not roots or len(nodes) > 64:
        return finding("incomplete", refs)
    extended = (max(times.values()) - min(times.values())).total_seconds() > 900
    local = len({e["entity"] for e in nodes.values()}) < 2
    if local and len(nodes) == 1:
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
        if not (extended or local) and network is not None and event["category"] == "network":
            binding = subjects["trace_id"], event["entity"], event["time"]
            network[binding].append((subjects.get("account"), steps[-1]))
    for step in steps:
        parent = "start" if step["parent"] is None else f'from step {step["parent"]}'
        step[
            "description"
        ] = f'{step["number"]}. {parent} · {step["scope"]} · {step["time"]} · {step["category"]} ({step["outcome"]})'
    # Only compare siblings with the same reported operation category.
    # A shared parent does not establish a shared target or a retry.
    branches = defaultdict(list)
    for step in steps:
        if step["parent"] and step["outcome"] in failed | {"success"}:
            branches[step["parent"], step["category"]].append(step)

    def check(owner, text, numbers):
        refs = dict.fromkeys(ref for n in numbers for ref in steps[n - 1]["evidence"])
        return dict(owner=owner, summary=text, evidence=list(refs), steps=numbers)

    checks = []
    for (parent, category), children in branches.items():
        stopped = [s["number"] for s in children if s["outcome"] in failed]
        succeeded = [s["number"] for s in children if s["outcome"] == "success"]
        if stopped and succeeded:
            checks.append(
                check(
                    "incident_scoping",
                    f"Compare {category} operations under step {parent}. "
                    f"Blocked or failed steps {', '.join(map(str, stopped))}. "
                    f"Successful steps {', '.join(map(str, succeeded))}. "
                    "Check which systems were affected and whether the successful operation was authorized.",
                    [parent, *stopped, *succeeded],
                )
            )
    state = (
        "mixed_outcomes"
        if checks
        else "interrupted"
        if any(e["outcome"] in failed for e in nodes.values())
        else "identity_change"
        if changes
        else "linked"
    )
    result = finding(state, refs, steps)
    if extended or local:
        # Keep provisional and single-system observations out of cross-system
        # delivery, token and escalation joins, even if the network step succeeded.
        result = finding("extended" if extended else "local", refs)
        result["observations"] = steps
        if extended:
            intervals = [(index[parent], index[key])
                         for key in order
                         if (parent := nodes[key]["subjects"].get("parent_span_id"))
                         and (times[key] - times[parent]).total_seconds() > 900]
            if not intervals:
                # Several short edges can span a long-running job.
                intervals = [(1, len(steps))]
            for start, end in intervals:
                checks.append(check(
                    "telemetry_health",
                    f"Verify coverage between steps {start} and {end}. Compare independent "
                    "timestamps and job history for a scheduled delay or missing records.",
                    [start, end],
                ))
        if state in {"interrupted", "mixed_outcomes"}:
            result["summary"] += " " + GUIDANCE[state][1]
    if changes and (extended or local or state in {"interrupted", "mixed_outcomes"}):
        result["summary"] += " " + GUIDANCE["identity_change"][1]
        for parent, child in sorted(changes, key=lambda pair: index[pair[1]]):
            checks.append(
                check(
                    "identity_access",
                    f"Check whether the account change from step {index[parent]} to step {index[child]} was authorized.",
                    [index[parent], index[child]],
                )
            )
    if checks:
        result["checks"] = checks
    return result


def questions(groups):
    for group in groups:
        yield dict(
            owner=group["owner"],
            state="gap" if group["state"] == "incomplete" else "check_scope",
            summary=group["summary"],
            evidence=group["evidence"],
        )
        # Keep the question budget available to other traces. Detailed
        # branch citations stay in the report and in each review binding.
        grouped = defaultdict(list)
        for check in group.get("checks", ()):
            grouped[check["owner"]].append(check)
        for owner, checks in grouped.items():
            yield dict(
                owner=owner,
                state="check_scope",
                summary=checks[0]["summary"]
                if len(checks) == 1
                else (
                    "Verify authorization for each reported account change."
                    if owner == "identity_access"
                    else "Verify collection coverage across the reported intervals."
                    if owner == "telemetry_health"
                    else "Check the scope and authorization of each successful sibling operation."
                ),
                evidence=list(
                    dict.fromkeys(ref for c in checks for ref in c["evidence"])
                ),
            )
