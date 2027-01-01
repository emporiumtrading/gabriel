"""Rebuild chronological leads from verified, retained console observations."""

from collections import defaultdict

from gabriel.identity.role_lessons import OUTCOME_CHECKS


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


def anonymous_tables(case, evidence, content, when):
    """Keep competing pseudonymous interpretations until another view supplies anchors."""
    import re
    from itertools import permutations
    from uuid import UUID, uuid5
    from gabriel.identity.browser_table_facts import provisional_tables

    lines = content.splitlines()
    if len(lines) > 1024:
        return
    number = budget = 0
    for i, line in enumerate(lines):
        if not line.startswith("\t\t") or line.startswith("\t\t\t"):
            continue
        number += 1
        names = [s.strip().lower() for s in line[2:].split("\t")]
        if len(names) != 6 or len(set(names)) != 6 or not all(
            re.fullmatch(r"(?:col(?:umn)?|field|attr(?:ibute)?)[_.-]?[0-9]{1,4}", n) for n in names
        ):
            continue
        rows = []
        for raw in lines[i+1:]:
            if raw.startswith("\t\t") and not raw.startswith("\t\t\t"):
                break
            if not raw.startswith("\t"):
                break
            cells = raw[1:].split("\t")
            if len(cells) != 6 or len(raw) > 1024 or len(rows) >= 64:
                rows.clear()
                break
            rows.append(cells)
        if len(rows) < 3:
            continue
        budget += len(rows)
        if budget > 64:
            return
        # Limit the hypothesis to a single host, principal and trace per export.
        # Column order and the order of the rows carry no evidentiary weight.
        fixed = [j for j, col in enumerate(zip(*rows)) if len(set(col)) == 1]
        if not 3 <= len(fixed) <= 4:
            continue
        candidates = []
        table = str(uuid5(UUID(evidence), f"anonymous/{number}"))
        for host, account, trace in permutations(fixed, 3):
            if not re.fullmatch("[0-9a-fA-F]{32}", rows[0][trace]):
                continue
            labels = names.copy()
            labels[host], labels[account], labels[trace] = "host", "account", "trace_id"
            body = "\t\t" + "\t".join(labels) + "\n" + "\n".join(lines[i+1:i+1+len(rows)])
            events = list(provisional_tables(case, table, body, when, anonymous_number=number))
            if not events or len({e["time"] for e in events}) != len(rows):
                continue
            for event in events:
                event["anonymous_mapping"] = True
            candidates.append(events)
        if candidates:
            yield candidates


def anchored_tables(sample, records):
    for candidates in sample.get("anonymous_tables", ()):
        # Never select the explanation whose outcomes happen to agree.
        # Match only subject and time, then challenge the proposed chronology.
        supported = []
        for events in candidates:
            anchors = {event["time"] for event in events
                       if any(tab != sample["tab"]
                              for _, _, _, tab in records.get(_record_key(event), ()))}
            if len(anchors) >= 2:
                supported.append(events)
        yield supported[0] if len(supported) == 1 else []


def unresolved_columns(samples):
    records = references(samples)
    for sample in samples:
        if any(not events for events in anchored_tables(sample, records)):
            yield dict(
                owner="telemetry_health", state="check_scope", anonymous_mapping=True,
                summary="Anonymous activity columns have no unique mapping. Seek labeled records "
                        "from another tab at two distinct event times. Verify the source schema.",
                evidence=[sample["evidence"]],
            )


def references(samples):
    """Only explicitly labeled activity can challenge a tentative interpretation."""
    records = defaultdict(list)
    if any(s.get("provisional_events") or s.get("anonymous_tables") for s in samples):
        for sample in samples:
            for event in sample.get("reported_events", ()):
                key = _record_key(event)
                if key and not event.get("transfer"):
                    records[key].append(
                        (sample["evidence"], event["category"], event["outcome"], sample["tab"])
                    )
    return records


def activities(sample, records):
    yield from sample.get("reported_events", ())
    inferred = list(sample.get("provisional_events", ()))
    for events in anchored_tables(sample, records):
        inferred.extend(events)
    for event in inferred:
        matches = []
        differs = False
        for ref, kind, outcome, _ in records.get(_record_key(event), ()):
            if ref == sample["evidence"]:
                continue
            matches.append(ref)
            differs |= (kind, outcome) != (event["category"], event["outcome"])
        yield dict(event, matched=matches, differs=differs)


def operation_key(event):
    return (event["operation"], event["entity"], event["time"], event["category"],
            tuple(sorted(event["subjects"].items())))


def operation_index(samples):
    decisions = defaultdict(list)
    gaps = []
    for sample in samples:
        if sample.get("operation_gap"):
            gaps.append(sample["evidence"])
        for row in sample.get("operation_reviews", ()):
            decisions[operation_key(row)].append((sample["evidence"], row["authorized"]))
    return decisions, gaps


def review_success(group, index):
    # Never apply a decision on the strength of a shared timestamp or session.
    operations = {row.get("operation") for _, row in group}
    if len(operations) != 1 or None in operations or not index:
        return None, []
    decisions, gaps = index
    event = group[0][1]
    matching = decisions.get(operation_key(event), ())
    refs = list(dict.fromkeys(ref for ref, _ in matching))
    values = {value for _, value in matching}
    if {"yes", "no"} <= values:
        return "conflicting_records", refs
    if "no" in values:
        return "denial_record", refs
    if values and (gaps or "unknown" in values):
        return "incomplete_records", refs + gaps
    if values == {"yes"}:
        return "approval_record", refs
    return None, []


REVIEW_TEXT = {
    "conflicting_records": "Authorization records disagree on the successful operation.",
    "denial_record": "The successful operation is reported as unauthorized. Verify impact promptly.",
    "approval_record": "Approval is reported for the successful operation only.",
    "incomplete_records": "Authorization evidence is incomplete. Do not assume approval.",
}


def operation_groups(moments):
    # Several operations may complete in one tick. Do not mix their citations.
    for group in moments.values():
        if group[0][1]["outcome"] != "success":
            yield group
            continue
        partitions = defaultdict(list)
        for ref, row in group:
            partitions[row.get("operation")].append((ref, row))
        yield from partitions.values()


def outcome_checks(moments, index=None, operation_states=None):
    """Compare outcomes within one verified stream, without asserting a retry."""
    previous = {}
    latest = {}
    for group in operation_groups(moments):
        event = group[0][1]
        category = event["category"]
        subjects = {(
            row["subjects"].get("account"), row["subjects"].get("program")
        ) for _, row in group}
        if len(subjects) != 1 or any(row.get("transfer") or row.get("inference") for _, row in group):
            previous.pop(category, None)
            continue
        account, program = subjects.pop()
        if not account:
            previous.pop(category, None)
            continue
        refs = list(dict.fromkeys(ref for ref, _ in group))
        if event["outcome"] in {"blocked", "failure"}:
            previous[category] = (account, program, event, refs)
        elif event["outcome"] == "success" and category in OUTCOME_CHECKS:
            review, extra = review_success(group, index)
            resumed = any(row.get("resume_operation") for _, row in group)
            paired = category in previous and previous[category][:2] == (account, program)
            if not (paired or review or resumed):
                continue
            sources = []
            if paired:
                _, _, earlier, sources = previous[category]
                detail = (f'{earlier["outcome"]} at {earlier["time"]}, success at {event["time"]}. '
                          'The operations may differ. ')
            else:
                detail = f'Success reported at {event["time"]}. '
                if resumed:
                    detail += "Prior case question revisited using current records only. "
            if operation_states is not None and event.get("operation"):
                operation_states[operation_key(event)] = review in (None, "incomplete_records", "conflicting_records")
            question = review or category
            owner, task = OUTCOME_CHECKS[question]
            state = {"denial_record": "prompt_review", "approval_record": "reported_approved"}.get(
                review, "check_scope"
            )
            # Keep distinct operations so a later approval cannot hide a denial.
            latest[category, event.get("operation"), review] = dict(
                owner=owner, state=state, outcome_change=question,
                **({"standalone": True} if not paired else {}),
                **({"resumed_operation": True} if resumed and not paired else {}),
                summary=(f'{category.capitalize()} · {detail}'
                         + (REVIEW_TEXT[review] + " " if review else "") + task),
                evidence=list(dict.fromkeys(sources + refs + extra)),
            )
    return list(latest.values())


def independent_checks(moments, reviews, operation_states):
    """A disputed sequence cannot establish order, but an exact audit match can stand alone."""
    grouped = defaultdict(list)
    corrections = set()
    for group in moments.values():
        for ref, event in group:
            if event.get("transfer") or event.get("inference"):
                continue
            if event.get("operation"):
                grouped[operation_key(event)].append((ref, event))
            elif event["outcome"] != "success":
                # An unkeyed correction could refer to any success of this
                # category at the same instant in this stream.
                corrections.add((event["time"], event["category"]))
    for key, group in grouped.items():
        if any(event["outcome"] != "success" or (event["time"], event["category"]) in corrections
               for _, event in group):
            continue
        # Isolate the operation so no failure, approval or actor from a
        # neighboring record can be treated as part of this check.
        for question in outcome_checks({0: group}, reviews):
            if question["outcome_change"] in REVIEW_TEXT:
                if operation_states is not None:
                    operation_states[key] = question["outcome_change"] in ("incomplete_records", "conflicting_records")
                question["summary"] += " Assessed separately from the disputed sequence."
                yield question


def collect_paths(paths, moments, reviews):
    """Index only unambiguous, ordered observations. Join keys remain private."""
    prefix = []
    for group in moments.values():
        event = group[0][1]
        account = event["subjects"].get("account")
        if not account or any(
            row.get("transfer") or row.get("inference") or row["subjects"] != event["subjects"]
            or row.get("operation") != event.get("operation") for _, row in group
        ):
            prefix = []
            continue
        prefix.append(dict(time=event["time"], description=f'{event["category"]} ({event["outcome"]})',
                           evidence=list(dict.fromkeys(ref for ref, _ in group))))
        if event["category"] == "network" and event["outcome"] == "success" and event.get("operation"):
            code, refs = review_success(group, reviews)
            key = (event["entity"], event["subjects"]["trace_id"], account, event["operation"], event["time"])
            paths[key] = (prefix, len(prefix), code, refs)


def reconstruct(samples, *, include_scope=False, include_witnesses=False, full=False, operation_states=None, operation_paths=None):
    from gabriel.identity.specialist_analysis import at

    streams = defaultdict(list)
    records = references(samples)
    reviews = operation_index(samples)
    for sample in samples:
        plan = (sample.get("routing") or {}).get("supervision", {})
        positions = plan.get("operation_positions", [])
        for number, event in enumerate(activities(sample, records), 1):
            if event.get("operation"):
                if operation_states is not None:
                    operation_states.setdefault(operation_key(event), False)
                if type(positions) is list and any(type(i) is int and i == number for i in positions):
                    event = dict(event, resume_operation=True)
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
        # Sender projections count as activity for skills. A sent record at
        # the same instant as a typed network operation is a different claim,
        # not another measurement of the operation's result.
        network_times = {t for t, _, _, e in rows if e.get("operation") and e["category"] == "network"}
        if network_times:
            rows = [r for r in rows if not (r[0] in network_times and r[3].get("sender_state") == "sent")]
        single = len({tab for _, tab, _, _ in rows}) == 1
        if single and (
            field not in {"trace_id", "logon_id"}
            or any("account" not in e["subjects"] for _, _, _, e in rows)
            or (len(rows) < 2 and not rows[0][3].get("operation"))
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
        unresolved = {} if operation_states is not None else None
        checks = outcome_checks(moments, reviews, unresolved) if explicit else []
        if len(accounts) > 1:
            reason = "Different accounts share this key. Verify ownership before linking the events."
        elif ambiguous:
            reason = "Records disagree or overlap at the same instant. Check the source clocks and original events."
        elif (ordered[-1][0] - ordered[0][0]).total_seconds() > 900:
            reason = "The observations span more than 15 minutes. Verify continuity and possible identifier reuse."
        elif len(kinds) < 2 and not checks:
            continue
        else:
            reason = None
        # Pair-level label leads already have their own lower-confidence review.
        if not explicit and len(kinds) < 3:
            continue
        isolated = []
        if reason and explicit and not any(row[3].get("inference") for row in ordered):
            isolated = list(independent_checks(moments, reviews, operation_states))
        if single and len(kinds) < 2 and reason and not isolated:
            # Surface a conflicting correction only for a possible transition.
            outcomes = {row[3]["outcome"] for row in ordered}
            if "success" not in outcomes or not outcomes.intersection({"failure", "blocked"}):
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
            if checks[0].get("anonymous_mapping"):
                caution = ("One export supplies this tentative sequence. Another tab matches the proposed "
                           "host, account and trace at two or more event times. Verify source independence. ")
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
            if isolated:
                extra["outcome_checks"] = isolated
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
        if operation_paths is not None and field == "trace_id" and not inference:
            collect_paths(operation_paths, moments, reviews)
        if explicit and not inference and checks:
            if operation_states is not None:
                operation_states.update(unresolved)
            extra["outcome_checks"] = checks
        steps = []
        for group in moments.values():
            event = group[0][1]
            row_refs = defaultdict(list)
            if single or full:
                for ref, item in group:
                    row_refs[ref].append(item["position"])
            steps.append(
                dict(
                    time=event["time"],
                    category=event["category"],
                    outcome=event["outcome"],
                    evidence=list(dict.fromkeys(ref for ref, _ in group)),
                    **(dict(activity_rows=dict(row_refs)) if single or full else {}),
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
                steps=steps if full or len(steps) <= 12 else steps[:6] + steps[-6:],
                omitted=0 if full else max(0, len(steps) - 12),
                detail=caution + detail,
                evidence=refs,
            )
        )
    findings.sort(
        key=lambda f: (
            bool(f.get("inferred")),
            f["state"] != "disputed",
            f["state"] == "label_only",
            not f.get("outcome_checks"),
            -(len(f["steps"]) + f.get("omitted", 0)),
        )
    )
    from gabriel.identity import operation_review
    operation_review.replay(findings, samples)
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


def with_urgent(rows, limit):
    """Keep the normal working set and every urgent finding beyond it."""
    return [row for i, row in enumerate(rows) if i < limit or row["state"] == "prompt_review"]


def specialist_priorities(checks):
    # A reported alert is a reason for rapid triage, never a finding of
    # unauthorized access. Do not infer closure from matching summaries.
    messages = {
        "reported_unresolved_high_or_critical_count": (
            "prompt_review", "A source reported an open high or critical alert. Verify its ID, status and affected assets promptly."
        ),
        "reported_uncertain_severe_count": (
            "check_scope", "A high or critical summary has an unknown status or zero count. Verify the alert register."
        ),
        "reported_unauthorized_activity_count": (
            "prompt_review", "A hunting observation reports unauthorized activity. Verify the audit record and scope promptly."
        ),
    }
    for check in checks:
        if check["signal"] in messages and check["evidence"]:
            state, summary = messages[check["signal"]]
            yield dict(owner=check["owner"], state=state, summary=summary,
                       specialist_signal=check["signal"], evidence=check["evidence"])


def brief(findings, priorities, conflicts, traces=(), deliveries=(), tokens=(), peers=()):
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
    changes = [q for f in confirmed_fields for q in f.get("outcome_checks", ())]
    conflicts = [*conflicts, *(q for q in changes if q["outcome_change"] == "conflicting_records")]
    measured = [g["comparison"] for g in peers if g.get("comparison")]
    disputed_scope = [c for c in measured if c["status"] == "conflict"]
    if prompt:
        action = "Prompt review"
        text = "A source reports unauthorized activity. Preserve the record and verify authority and impact."
        if any(t["state"] == "prompt_review" for t in tokens):
            text = "Preserve the identity records and verify effective access promptly. Token misuse is unconfirmed."
        if any(d.get("identity_link", {}).get("state") == "urgent" for d in deliveries):
            text = "Verify token enforcement and delivery scope promptly. A shared token and timestamp do not establish unauthorized data loss."
        if any(q.get("outcome_change") == "delivery_scope" for q in prompt):
            text = ("A reported delivery matches a successful network operation marked unauthorized. "
                    "Verify the object, recipient and impact promptly. Transfer permission is a separate decision.")
        alerts = [q for q in prompt if q.get("specialist_signal") == "reported_unresolved_high_or_critical_count"]
        if alerts:
            alert_text = ("Verify the reported high or critical alert against the original alert ID and current disposition. "
                          "A summary alone cannot establish compromise.")
            text = alert_text if len(alerts) == len(prompt) else text + " " + alert_text
        basis = prompt
        disputed = [d for d in deliveries if d["state"] == "disputed"]
        if disputed:
            text += (" Reconcile sources before linking the disputed transfer records. "
                     "Compare sender and receiver identifiers, times, outcomes and byte counts. "
                     "The disputed records do not establish delivery.")
            basis = [*prompt, *disputed]
    elif blocked or conflicts or disputed_scope or any(t["code"] == "conflict" for t in tokens) or any(g["state"] == "disputed" for g in peers):
        action = "Reconcile sources"
        text = "Resolve competing records before extending the timeline."
        basis = blocked + conflicts + [t for t in tokens if t["code"] == "conflict"]
        if disputed_scope:
            text += " Resolve inconsistent comparison outcomes before expanding scope."
            basis += disputed_scope + [g for g in peers if g.get("comparison") in disputed_scope]
        if disputed_peers := [g for g in peers if g["state"] == "disputed"]:
            text += " Reconcile the endpoint records before linking systems."
            basis += disputed_peers
    elif any(q.get("agreement") is False for q in changes):
        action = "Review model disagreement"
        text = "Verify the authorization record and successful operation with an analyst."
        basis = [q for q in changes if q.get("agreement") is False]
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
    elif any(t["state"] == "extended" for t in traces):
        action = "Verify trace continuity"
        text = ("Compare source clocks and job history before relying on the reported parent references. "
                "Duration alone cannot establish a conflict or continuous activity.")
        basis = [t for t in traces if t["state"] == "extended"]
    elif any(t["steps"] for t in traces):
        action = "Review cross-system trace"
        text = "Verify the reported parent records and expected service relationships. A trace does not establish malicious activity."
        basis = [t for t in traces if t["steps"]]
    elif changes and all(q["state"] == "reported_approved" for q in changes):
        action = "Verify approval provenance"
        text = "Reported approvals cover the successful operations only. Verify the source and scope before clearing."
        basis = changes
    elif any(q.get("standalone") and q["state"] == "check_scope" for q in changes):
        action = "Verify operation authorization"
        text = "Obtain an audit decision for the observed success. Prior questions do not establish earlier activity."
        basis = [q for q in changes if q["state"] == "check_scope"]
    elif changes:
        action = "Check later successes"
        text = ("An earlier failure or block was followed by a reported success in the same "
                "activity category. Verify the operation and authorization before judging containment.")
        basis = [q for q in changes if q["state"] != "reported_approved"]
    elif any(g["state"] == "candidate" for g in peers):
        action = "Verify cross-host activity"
        text = "Compare the endpoint observations with the approved service and sign-in records."
        basis = [g for g in peers if g["state"] == "candidate"]
        if additional := [c for c in measured if c["status"] == "additional"]:
            action = "Verify expanded scope"
            text = ("The comparison found additional activity. Confirm account ownership and approved "
                    "service relationships before treating any additional system or account as affected.")
            basis += additional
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
    elif any(q.get("specialist_signal") == "reported_uncertain_severe_count" for q in priorities):
        action = "Verify alert status"
        text = "Check the source register before treating an ambiguous alert summary as open or closed."
        basis = [q for q in priorities if q.get("specialist_signal") == "reported_uncertain_severe_count"]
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

    unresolved = tuple(tuple(q["evidence"]) for q in report.get("event_questions", ())
                       if q.get("anonymous_mapping") and q["evidence"][0] in here)
    if unresolved:
        return "unverified", unresolved
