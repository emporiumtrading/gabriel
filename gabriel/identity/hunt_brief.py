"""Evidence options and replay for a read-only closing review."""
import hashlib
import json
import re

# The local reviewer gets only these statements and aggregate counts. Row
# references resolve to the actual devices, programs and times only at display.
TOPICS = {
    "program_with_counter": (
        "Flagged program, resource activity and initiated connection in order with a positive outbound counter for the same connection",
        "Managed synchronization may account for the sequence. The counter cannot identify the contents.",
        "Compare file access records and transfer manifests with the destination owner and approved change window.",
        "dfir_evidence",
    ),
    "program_activity": (
        "Flagged program, resource activity and initiated connection in order under one device and program label",
        "An authorized updater or a different process with the same name could explain this timing.",
        "Match process instance identifiers against the resource access and connection records.",
        "threat_hunting",
    ),
    "account_activity": (
        "Authentication, activity and network groups in order under one device and account label",
        "The authentication could have failed. Separate sessions can share an account name.",
        "Verify the login outcome and session identifiers before associating the activity with a person.",
        "identity_access",
    ),
    "shared_counter": (
        "A positive outbound counter overlaps multiple connections on the same device to the same destination",
        "A different program or port may account for the measured traffic.",
        "Check a flow identifier and source port before associating the bytes with a program.",
        "dfir_evidence",
    ),
    "connection_counter": (
        "A connection interval has positive outbound counters",
        "Routine service traffic can generate the same counters.",
        "Verify destination ownership and the application record for this interval.",
        "dfir_evidence",
    ),
    "withdrawn": (
        "New evidence introduced competing predecessors for a previously unique match",
        "Overlapping collection windows or reused labels may explain the discrepancy.",
        "Compare original event identifiers and clock offsets before relying on the disputed link.",
        "incident_scoping",
    ),
    "sequence": (
        "Two ordered comparisons share the same middle row and type of label",
        "Even unique timing matches can reflect separate sessions or processes.",
        "Check session and process identifiers across all three events.",
        "incident_scoping",
    ),
    "coverage": (
        "No qualifying sequence or outbound comparison in the sampled evidence",
        "Missing sources or sampling could hide relevant activity.",
        "Reconcile the inventory and collection interval with the original source counts.",
        "telemetry_health",
    ),
}

PRIORITIES = {
    "verify_source": "Check source integrity and timing before relying on these groups",
    "insufficient_evidence": "Withhold judgment and verify collection coverage",
    "investigate": "Continue investigation with a targeted evidence check",
    "prompt_review": "Escalate promptly for analyst review",
}


def topics(report):
    decision = report["disposition"]
    entries = []
    for kind, refs in zip(decision["path_kinds"], decision["paths"], strict=True):
        entries.append((kind, refs))
    review = report.get("comparison_review", {})
    for chain in review.get("chains", []):
        entries.append(("sequence", chain["references"]))
    # Retain conflicting evidence even when many other paths exist.
    for item in review.get("current", []):
        if item["changes"]["withdrawn"]:
            revision = next(r for r in item["revisions"] if r["change"] == "withdrawn")
            refs = [*revision["before"], *revision["after"], revision["ref"]]
            entries.append(("withdrawn", list(dict.fromkeys(refs))))
            break
    if not entries:
        entries.append(("coverage", [report["receipts"][0]["ref"]]))
    # Repeated paths of one kind must not dominate the reviewers' menu.
    # The full report retains the other examples and totals.
    distinct = {}
    for kind, refs in entries:
        distinct.setdefault(kind, refs)
    return list(distinct.items())


def menu(entries, *, legacy=False):
    """Offer a priority and a specific next check as one evidence-bound choice."""
    options = []
    for i, (kind, _) in enumerate(entries):
        if kind == "coverage":
            options.append((i, "insufficient_evidence"))
        else:
            options.append((i, "investigate"))
            if kind == "program_with_counter" or (legacy and kind == "connection_counter"):
                options.append((i, "prompt_review"))
    if len(options) == 1:
        options.append((0, "verify_source"))
    return options


def binding(report, entries, *, legacy=False):
    inputs = [
        [(r["ref"], r["digest"], r["at"]) for r in report["receipts"]],
        entries,
        report["disposition"]["incomplete"],
    ]
    # Old reports stored positional votes. Never reinterpret a saved index
    # when a standalone counter loses its escalation option.
    if not legacy and any(kind == "connection_counter" for kind, _ in entries):
        inputs.append(menu(entries))
    return hashlib.sha256(
        json.dumps(inputs, separators=(",", ":")).encode()
    ).hexdigest()


def restore(report, saved):
    """Preferences are advisory. All evidence, wording and ranks are rebuilt."""
    entries = topics(report)
    legacy = (
        type(saved) is dict
        and any(kind == "connection_counter" for kind, _ in entries)
        and saved.get("binding") == binding(report, entries, legacy=True)
    )
    options = menu(entries, legacy=legacy)
    if (
        type(saved) is not dict
        or set(saved) != {"binding", "lead", "challenge", "decision"}
        or saved["binding"] != binding(report, entries, legacy=legacy)
        or any(
            type(saved[k]) is not int or not 0 <= saved[k] < len(options)
            for k in ("lead", "challenge", "decision")
        )
    ):
        raise ValueError("Unbound closing review")
    selections = {}
    for speaker in ("lead", "challenge", "decision"):
        index, priority = options[saved[speaker]]
        kind, refs = entries[index]
        finding, alternative, action, owner = TOPICS[kind]
        if priority == "verify_source":
            owner = "telemetry_health"
            alternative = "Collection delays, filtering or clock differences could distort this sample."
            action = "Compare source timestamps and collection settings against the ingestion audit."
        selections[speaker] = dict(
            priority=priority,
            finding=finding,
            alternative=alternative,
            action=action,
            owner=owner,
            references=refs,
        )
    return dict(saved=saved, selections=selections)


def citation(report, ref):
    """Resolve a citation locally. Never feed source labels back into a prompt."""
    match = re.fullmatch(r"Q([1-9][0-9]*)(?: row ([1-9][0-9]*))?", ref)
    if not match:
        raise ValueError("Invalid closing reference")
    receipt = report["receipts"][int(match[1]) - 1]
    if not match[2]:
        return ref + " · " + receipt["stage"]
    row = receipt["rows"][int(match[2]) - 1]
    from datetime import datetime, timezone

    def stamp(value):
        return datetime.fromtimestamp(value, timezone.utc).strftime("%Y-%m-%d %H:%M:%S")

    parts = [ref, receipt["stage"].replace("_", " ")]
    if "starttime" in row and "endtime" in row:
        parts.append(stamp(row["starttime"]) + " to " + stamp(row["endtime"]) + " UTC")
    for field in (
        "device",
        "actor",
        "program",
        "eventclass",
        "category",
        "peer",
        "band",
    ):
        if row.get(field):
            parts.append(field + " " + str(row[field]))
    return " · ".join(parts)
