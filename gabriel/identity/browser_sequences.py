"""Rebuild chronological leads from verified, retained console observations."""

from collections import defaultdict

from gabriel.identity.specialist_analysis import at


BINDINGS = {
    "trace_id": "trace identifier",
    "logon_id": "logon identifier",
    "account": "account label",
    "program": "program label",
}


def _record_key(event):
    subjects = event["subjects"]
    for field in ("trace_id", "logon_id"):
        if field in subjects and "account" in subjects and "span_id" not in subjects:
            return (
                event.get("reported_host", event["entity"]),
                field,
                subjects[field],
                subjects["account"],
                event["time"],
            )


def references(samples):
    """Only explicitly labeled activity can challenge a tentative interpretation."""
    records = defaultdict(list)
    if any(s.get("provisional_events") for s in samples):
        for sample in samples:
            for event in sample.get("reported_events", ()):
                key = _record_key(event)
                if key and not event.get("transfer"):
                    records[key].append(
                        (sample["evidence"], event["category"], event["outcome"])
                    )
    return records


def activities(sample, records):
    yield from sample.get("reported_events", ())
    for event in sample.get("provisional_events", ()):
        matches = []
        differs = False
        for ref, kind, outcome in records.get(_record_key(event), ()):
            if ref == sample["evidence"]:
                continue
            matches.append(ref)
            differs |= (kind, outcome) != (event["category"], event["outcome"])
        yield dict(event, matched=matches, differs=differs)


def reconstruct(samples, *, include_scope=False, include_witnesses=False):
    streams = defaultdict(list)
    records = references(samples)
    for sample in samples:
        for number, event in enumerate(activities(sample, records), 1):
            if "span_id" in event["subjects"]:
                # Respect explicit branches instead of assuming a linear session.
                continue
            for field in BINDINGS:
                if field in event["subjects"]:
                    # A row belongs to one stream. An account or program
                    # shared by two traces must never bridge those traces.
                    key = event["entity"], field, event["subjects"][field]
                    streams[key].append(
                        (
                            at(event["time"]),
                            sample["tab"],
                            sample["evidence"],
                            dict(event, position=event.get("row_number", number)),
                        )
                    )
                    break
    findings = []
    for (host, field, _), rows in streams.items():
        single = len({tab for _, tab, _, _ in rows}) == 1
        if single and (
            field not in {"trace_id", "logon_id"}
            or any("account" not in e["subjects"] for _, _, _, e in rows)
            or len({e["category"] for _, _, _, e in rows}) < 2
        ):
            continue
        ordered = sorted(rows, key=lambda row: row[0])
        accounts = set()
        moments = defaultdict(list)
        for moment, tab, ref, event in ordered:
            if "account" in event["subjects"]:
                accounts.add(event["subjects"]["account"])
            moments[moment].append((ref, event))
        kinds = {event["category"] for _, _, _, event in rows}
        ambiguous = any(
            len({(event["category"], event["outcome"]) for _, event in group}) > 1
            for group in moments.values()
        )
        explicit = field in {"trace_id", "logon_id"}
        if len(accounts) > 1:
            reason = "Different accounts share this key. Verify ownership before linking the events."
        elif ambiguous:
            reason = "Records disagree or overlap at the same instant. Check the source clocks and original events."
        elif (ordered[-1][0] - ordered[0][0]).total_seconds() > 900:
            reason = "The observations span more than 15 minutes. Verify continuity and possible identifier reuse."
        elif len(kinds) < 2:
            continue
        else:
            reason = None
        # Pair-level label leads already have their own lower-confidence review.
        if not explicit and len(kinds) < 3:
            continue
        refs = list(dict.fromkeys(row[2] for row in ordered))
        extra = {}
        if single:
            extra["single_tab"] = True
        if include_witnesses and explicit and not single:
            by_observation = defaultdict(set)
            for moment, _, ref, event in ordered:
                signature = (
                    moment,
                    event["category"],
                    event["outcome"],
                    event["subjects"].get("account"),
                )
                by_observation[signature].add(ref)
            extra["witnesses"] = [
                (sig[1], sig[2], refs) for sig, refs in by_observation.items()
            ]
        inference = ordered[0][3].get("inference")
        if inference:
            extra["inferred"] = True
        if include_scope and not inference:
            # Only the report renderer can see the join keys. Never publish
            # these identifiers in the API or the exported report.
            scope = [("host", host)]
            for key in ("account", "program"):
                scope.extend(
                    (key, v)
                    for v in sorted(
                        {
                            ev["subjects"][key]
                            for _, _, _, ev in ordered
                            if key in ev["subjects"]
                        }
                    )
                )
            extra["scope"] = scope
        caution = (
            "One tab only. Obtain independent records before inferring a connection. "
            if single
            else ""
        )
        if inference:
            checks = [e for _, _, _, e in ordered]
            refs = list(
                dict.fromkeys([*refs, *(r for e in checks for r in e["matched"])])
            )
            if any(e["differs"] for e in checks):
                extra["mapping_check"] = "conflict"
                reason = "Explicitly labeled activity disagrees with the inferred sequence. Reconcile the original records."
            elif all(e["matched"] for e in checks):
                extra["mapping_check"] = "consistent"
                caution += "Labeled records agree on every step. Multiple views may mirror one source. "
            elif any(e["matched"] for e in checks):
                extra["mapping_check"] = "partial"
                caution += "Labeled records agree on some steps only. "
            else:
                extra["mapping_check"] = "unverified"
            caution = inference + " " + caution
        if reason:
            findings.append(
                dict(
                    binding=BINDINGS[field],
                    **extra,
                    state="disputed",
                    detail=caution + reason,
                    steps=[],
                    evidence=refs,
                )
            )
            continue
        steps = []
        for group in moments.values():
            event = group[0][1]
            row_refs = defaultdict(list)
            if single:
                for ref, item in group:
                    row_refs[ref].append(item["position"])
            steps.append(
                dict(
                    time=event["time"],
                    category=event["category"],
                    outcome=event["outcome"],
                    evidence=list(dict.fromkeys(ref for ref, _ in group)),
                    **(dict(activity_rows=dict(row_refs)) if single else {}),
                )
            )
        detail = (
            "Verify the source clock and the identifier's lifetime."
            if explicit
            else "Matching labels can refer to separate sessions. Obtain a shared trace or logon identifier."
        )
        if any(s["outcome"] in {"failure", "blocked"} for s in steps):
            detail += " At least one action failed or was blocked. Do not infer a successful transition."
        findings.append(
            dict(
                binding=BINDINGS[field],
                **extra,
                state="provisional"
                if inference
                else "ordered"
                if explicit
                else "label_only",
                steps=steps[:12],
                omitted=max(0, len(steps) - 12),
                detail=caution + detail,
                evidence=refs,
            )
        )
    findings.sort(
        key=lambda f: (
            bool(f.get("inferred")),
            f["state"] != "disputed",
            f["state"] == "label_only",
            -len(f["steps"]),
        )
    )
    return findings


def questions(findings):
    for finding in findings:
        if finding.get("inferred"):
            yield dict(
                owner="telemetry_health",
                state="check_scope",
                summary=finding["detail"],
                evidence=finding["evidence"],
            )
            continue
        disputed = finding["state"] == "disputed"
        yield dict(
            owner="incident_scoping" if disputed else "threat_hunting",
            state="check_scope",
            summary=(
                "Resolve conflicting scope or timing"
                if disputed
                else "Verify the sequence against an independent source"
            )
            + " for the shared "
            + finding["binding"]
            + ".",
            evidence=finding["evidence"],
        )


def brief(findings, priorities, conflicts, traces=(), deliveries=(), tokens=()):
    # Never infer an attack or clear a case from event order alone.
    prompt = [q for q in priorities if q["state"] == "prompt_review"]
    confirmed_fields = [f for f in findings if not f.get("inferred")]
    blocked = [
        f
        for f in findings
        if f["state"] == "disputed"
        and (not f.get("inferred") or f.get("mapping_check") == "conflict")
    ]
    gaps = [q for q in priorities if q["state"] == "gap"]
    if prompt:
        action = "Prompt review"
        text = "A source reports unauthorized activity. Preserve the record and verify authority and impact."
        if any(t["state"] == "prompt_review" for t in tokens):
            text = "Preserve the identity records and verify effective access promptly. Token misuse is unconfirmed."
        if any(d.get("identity_link", {}).get("state") == "urgent" for d in deliveries):
            text = "Verify token enforcement and delivery scope promptly. A shared token and timestamp do not establish unauthorized data loss."
        basis = prompt
    elif blocked or conflicts or any(t["code"] == "conflict" for t in tokens):
        action = "Reconcile sources"
        text = "Resolve competing records before extending the timeline."
        basis = blocked + conflicts + [t for t in tokens if t["code"] == "conflict"]
    elif any(t.get("agreement") is False for t in tokens):
        action = "Review model disagreement"
        text = "Compare the reported token status and use against issuer records before disposition."
        basis = [t for t in tokens if t.get("agreement") is False]
    elif any(d.get("agreement") is False for d in deliveries):
        action = "Review model disagreement"
        text = "Check the cited transfer records with an analyst before acting on the recommendation."
        basis = [d for d in deliveries if d.get("agreement") is False]
    elif any(d["state"] == "reported_delivery" for d in deliveries):
        basis = [d for d in deliveries if d["state"] == "reported_delivery"]
        if any(d["authority"] == "unknown" for d in basis):
            action = "Verify authorization"
            text = "Obtain the missing decision for the reported delivery. Verify who approved the destination and scope."
            basis = [d for d in basis if d["authority"] == "unknown"]
        else:
            action = "Verify approved scope"
            text = "Confirm the reported approval covers the actual recipient, object and time before clearing the transfer."
    elif any(d["state"] == "interrupted" for d in deliveries):
        action = "Check for retries"
        text = (
            "A reported interruption does not exclude a separate successful transfer."
        )
        basis = [d for d in deliveries if d["state"] == "interrupted"]
    elif any(t["state"] == "mixed_outcomes" for t in traces):
        action = "Verify successful branches"
        text = "A block on one branch does not establish containment. Check the reported successes against independent activity and authorization records."
        basis = [
            check
            for trace in traces
            if trace["state"] == "mixed_outcomes"
            for check in trace["checks"]
            if check["owner"] == "incident_scoping"
        ]
    elif any(t["steps"] for t in traces):
        action = "Review cross-system trace"
        text = "Verify the reported parent records and expected service relationships. A trace does not establish malicious activity."
        basis = [t for t in traces if t["steps"]]
    elif confirmed_fields:
        action = "Investigate sequence"
        text = "Compare the reported event order with authorized activity. Timing alone cannot establish causation or data loss."
        basis = confirmed_fields
    elif findings:
        action = "Verify field mapping"
        text = "Check the inferred columns against the source schema before relying on this chronology."
        basis = findings
    elif tokens:
        action = "Verify token history"
        text = tokens[0]["summary"]
        basis = tokens
    elif gaps:
        action = "Verify coverage"
        text = "Missing or stale telemetry limits the assessment."
        basis = gaps
    else:
        return None
    return dict(
        action=action,
        detail=text,
        evidence=list(dict.fromkeys(ref for row in basis for ref in row["evidence"])),
        sequences=findings[:8],
        omitted=max(0, len(findings) - 8),
        coverage_gap=bool(gaps),
    )


def mapping_request(report, tab):
    here = {s["evidence"] for s in report["sources"] if s["tab"] == tab}
    groups = (report.get("incident_brief") or {}).get("sequences", ())
    # Cross-tab matches are citations, not authority to direct a different tab.
    for state in ("conflict", "partial", "unverified"):
        refs = tuple(
            tuple(g["evidence"])
            for g in groups
            if g.get("inferred")
            and g["evidence"][0] in here
            and g.get("mapping_check") == state
        )
        if refs:
            return state, refs
    return None
