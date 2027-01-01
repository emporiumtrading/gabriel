"""Reproducible run-level text report from verified case views only."""
from collections import defaultdict
from uuid import UUID

from gabriel.identity import browser_sequences


def coverage_text(coverage):
    count = coverage["candidates"]
    missing = coverage["uncaptured"]
    details = [
        f"{name.replace('_',' ')} ({n})" for name, n in coverage["roles"].items()
    ]
    if coverage["unassigned"]:
        details.append(f'other views ({coverage["unassigned"]})')
    return (
        f"{count} linked views identified across tabs. {missing} without a recorded capture."
        + (" Remaining areas include " + ", ".join(details) + "." if details else "")
        + " Unseen links and hidden controls are outside this count."
    )


def urgent_concerns(report):
    concerns = defaultdict(set)
    for name, role in report["roles"].items():
        for concern in role.get("concerns", ()):
            concerns[name, concern["statement"]].update(concern["evidence"])
    return concerns


def replay_questions(case, samples, report):
    """Recheck saved assignments against the selected evidence after restart."""
    from gabriel.identity.referral_memory import basis
    from gabriel.identity.local_investigation import referral_return

    views = {s["evidence"]: s for s in samples}
    rows = {}
    for sample in samples:
        plan = (sample.get("routing") or {}).get("supervision", {})
        question = plan.get("specialist_question")
        if not question:
            continue
        refs = plan.get("referral_basis")
        scope = basis(case, samples, report, question["sender"], refs)
        matched = []
        if scope:
            role = report["roles"][question["recipient"]]
            checked = {ref for run in (role["skill"], *role["additional_skills"])
                       if run["executed"] for ref in run["evidence"]}
            for ref in views:
                if ref in checked and referral_return(
                    case, dict(question, evidence=refs, returned=ref, checks=True),
                    views, {scope[0]}
                )["state"] == "additional":
                    matched.append(ref)
        rows[sample["evidence"]] = dict(
            summary=("Additional checks on the same subject. Verify whether they answer the question."
                     if matched else "Open question. No additional check on the same subject could be verified."),
            evidence=list(dict.fromkeys([sample["evidence"], *(refs if scope else ()), *matched])),
        )
    return rows


def live_returns(report):
    """Report the session's actual follow-ups separately from saved assignments."""
    from gabriel.identity.device_review import CHALLENGES
    advice = report.get("device_reviews", {})
    for review in advice.get("decisions", ()):
        first, second = review["first"], review["second"]
        sender, peer = [review[key].replace("_", " ").title() for key in ("sender", "peer")]
        owner, step = CHALLENGES[review["choice"]]
        if first == second:
            summary = f"{sender} and {peer} proposed the same check on one return."
        else:
            other = first if review["choice"] == second else second
            alternative = CHALLENGES[other][0].replace("_", " ").title()
            summary = (f"{sender} and {peer} disagreed. Gabriel selected "
                       f"{owner.replace('_', ' ').title()} and retained {alternative} as the alternative.")
        yield f"{summary} {step} Independent evidence still required.", review["evidence"]
    for question, result in zip(advice.get("challenges", ()), advice.get("comparisons", ())):
        if result["state"] in {"unresolved","disputed"}:
            refs = list(dict.fromkeys([*question["evidence"], *result["evidence"]]))
            yield "Open comparison · " + result["summary"], refs
    for row in advice.get("followups", ()):
        sender = row["sender"].replace("_", " ").title()
        recipient = row["recipient"].replace("_", " ").title()
        refs = list(row["evidence"])
        if row.get("returned"):
            refs.append(row["returned"])
        linkage = (row.get("return_review") or {}).get("state")
        if row.get("transfer_review"):
            yield ("Gabriel requested a second opinion from Threat Hunting and Identity Access. "
                   f"The separate authorization record reports {row['transfer_review']} permission. "
                   "The record alone does not establish intent."), refs
            continue
        if not row.get("returned"):
            state = "Awaiting evidence"
        elif not row.get("checks"):
            reason = {
                "unlinked": "The returned record could not be linked to the original subject",
                "ambiguous": "Multiple subjects or alerts prevent a reliable match",
                "repeated": "The returned view repeats the original evidence",
            }.get(linkage, "No supporting check on the returned view")
            state = "Open question. " + reason
        elif row.get("retained"):
            state = "Saved evidence on the same subject. Verify relevance before closing"
        elif not linkage:
            state = "Checks returned. A subject match has not been verified"
        else:
            state = "Checks returned for review"
        yield f'{sender} → {recipient} · {row["step"]} · {state}', list(dict.fromkeys(refs))


def build(run_id, samples, report, recorded):
    refs = {s["evidence"]: i for i, s in enumerate(samples, 1)}

    def cite(ids):
        # Missing citations invalidate the report instead of weakening a claim.
        numbers = sorted({refs[ref] for ref in ids})
        if not numbers:
            raise ValueError("missing_investigation_evidence")
        return "[" + ", ".join(map(str, numbers)) + "]"

    lines = [
        "Gabriel | Browser investigation report",
        f"Run {UUID(str(run_id))}",
        f"Partial coverage · {len(samples)} selected views from {recorded} recorded captures.",
        "Rebuilt with current local rules. This snapshot may cover a run still in progress.",
        "Capture integrity was checked. Source accuracy and compromise remain unverified.",
        "",
        "Assessment and escalation",
    ]
    if recorded > len(samples):
        lines.insert(4, "Earlier views were replaced or omitted. A missing finding does not establish resolution.")
    if "view_coverage" in report:
        lines.insert(4, coverage_text(report["view_coverage"]))
    concerns = urgent_concerns(report)
    brief = report["incident_brief"]
    if concerns and (not brief or brief["action"] != "Prompt review"):
        lines.append("Prompt review · Verify the specialist concerns below.")
    if brief:
        lines.append(f'{brief["action"]} · {brief["detail"]} {cite(brief["evidence"])}')
    elif not concerns and report["priorities"]:
        lines.append(
            "Verify scope · Check the source records before deciding whether to escalate."
        )
    elif not concerns:
        lines.append(
            "Undetermined · The selected records do not justify closing the investigation."
        )
    for (name, statement), ids in concerns.items():
        lines.append(f'{name.replace("_", " ").title()} · {statement} {cite(ids)}')
        lines.append("  Alternative to check · " + report["roles"][name]["challenge"])
    lines.append("No containment or external notification is performed by this report.")

    if report.get("peer_activity"):
        from gabriel.identity.browser_peers import lines as peer_lines
        lines.extend(["", "Cross-host activity"])
        for statement, ids in peer_lines(report["peer_activity"]):
            lines.append(f"{statement} {cite(ids)}")
        if report["peer_omitted"]:
            lines.append(f'{report["peer_omitted"]} additional endpoint groups omitted.')

    if report.get("deliveries"):
        lines.extend(
            [
                "",
                "Transfer review",
                "Separate tabs may mirror one source. Verify provenance before concluding data loss.",
            ]
        )
        for i, entry in enumerate(report["deliveries"], 1):
            lines.append(f'{i}. {entry["summary"]} {cite(entry["evidence"])}')
            from gabriel.identity.browser_delivery import missing_record
            request = missing_record(entry)
            if request:
                owner, question = request
                lines.append(f'  Open check for {owner.replace("_", " ").title()} · {question}')
            if entry.get("state") == "disputed" and entry.get("preceding_activity"):
                lines.append("  Activity linked to the sender record only. The transfer remains disputed.")
                for step in entry["preceding_activity"]:
                    lines.append(f'  {step["time"]} · {step["description"]} {cite(step["evidence"])}')
                lines.append("  Compare the destination receipt and byte count with the original dispatch record before extending this sequence.")
            for link in (entry.get("identity_link"), entry.get("operation_link")):
                if not link:
                    continue
                lines.append(f'  {link["summary"]} {cite(link["evidence"])}')
                lines.append("  Linked observations · Equal timestamps do not establish order.")
                for step in link["timeline"]:
                    lines.append(f'  {step["time"]} · {step["description"]} {cite(step["evidence"])}')
            if lead := entry.get("trace_lead"):
                lines.append(f'  {lead["summary"]} {cite(lead["evidence"])}')
            for check in entry.get("field_checks", ()):
                lines.append(f'  {check["summary"]} {cite(check["evidence"])}')
            if question := entry.get("open_comparison"):
                lines.append(f'  Open comparison · {question["question"]} {cite(question["evidence"])}')
            for ref,positions in entry.get("positions",{}).items():
                lines.append(f'  Validated transfer records {", ".join(map(str,positions))} {cite([ref])}')
            for side, side_refs in entry["sides"].items():
                lines.append(f"  {side.title()} {cite(side_refs)}")
        if report["deliveries_omitted"]:
            lines.append(
                f'{report["deliveries_omitted"]} additional transfer groups omitted.'
            )

    for followup in report.get("authorization_checks", ()):
        lines.append(f'Identity follow-up · {followup["summary"]} {cite(followup["evidence"])}')

    if report.get("timing_checks"):
        lines.extend(["", "Timing hypotheses", "A timing match alone does not establish cause or intent."])
        for test in report["timing_checks"]:
            lines.append(f'{test["summary"]} {cite(test["evidence"])}')

    if report.get("token_reviews"):
        lines.extend(["", "Token history", "Each group uses the same reported entity and token identifier. Verify issuer, clocks and effective policy."])
        for n, item in enumerate(report["token_reviews"],1):
            lines.append(f'{n}. {item["summary"]} {cite(item["evidence"])}')
            if item.get("model_review"):
                lines.append(f'  {item["model_review"]} {cite(item["evidence"])}')
            if attempt := item.get("later_attempt"):
                lines.append(f'  {attempt["summary"]} {cite(attempt["evidence"])}')
            for step in item["timeline"]:
                lines.append(f'  {step["time"]} · {step["description"]} {cite(step["evidence"])}')
        if report["token_reviews_omitted"]:
            lines.append(f'{report["token_reviews_omitted"]} additional token checks omitted.')
    for summary, evidence in live_returns(report):
        lines.append(f'Live follow-up · {summary} {cite(evidence)}')
    for view in report["sources"]:
        if "prior_case_navigation_hint" in view.get("capabilities", ()):
            lines.append(f'Prior case navigation hint · Verify the contents of the rediscovered link. {cite([view["evidence"]])}')
        plan = (view.get("routing") or {}).get("supervision", {})
        if plan.get("peer_check"):
            from gabriel.identity.browser_peers import assignment
            if task := assignment(plan):
                lines.append(f'{task} {cite([view["evidence"]])}')
        if plan.get("check_routing"):
            owners = ", ".join(role.replace("_", " ").title() for role in plan["check_owners"])
            lines.append(f'Follow-up by {plan["check_routing"]} · {plan["lead"].replace("_", " ").title()} · Eligible specialists · {owners} {cite([view["evidence"]])}')
        if plan.get("specialist_question"):
            from gabriel.identity.device_review import assignment_text
            lines.append(f'{assignment_text(plan)} {cite([view["evidence"]])}')
            if status := report.get("assignment_status", {}).get(view["evidence"]):
                lines.append(f'  {status["summary"]} {cite(status["evidence"])}')
        if plan.get("resume_question"):
            lines.append(f'Prior case question · {plan["resume_question"]} {cite([view["evidence"]])}')
    if report.get("specialist_followups"):
        lines.extend(["", "Open specialist checks"])
        for entry in report["specialist_followups"]:
            owner = entry["owner"].replace("_", " ").title()
            lines.append(f'{owner} · {entry["summary"]}. {entry["question"]} {cite(entry["evidence"])}')
    lines.extend(["", "Reported observations and open questions"])
    for item in report["priorities"]:
        if item.get("peer_comparison") or item in report.get("timing_checks", ()):
            continue
        owner = item["owner"].replace("_", " ").title()
        lines.append(f'{owner} · {item["summary"]} {cite(item["evidence"])}')
    for item in report["comparisons"]:
        if item["owner"] != "incident_scoping" and item["summary"] not in {
            p["summary"] for p in report["priorities"]
        }:
            lines.append(f'{item["summary"]} {cite(item["evidence"])}')
    # Rebuild the evidence comparison even after the device queue has gone.
    # Report only typed observations, never speculative model prose.
    grouped = [
        item
        for item in report["comparisons"]
        if item["owner"] != "incident_scoping" and item.get("pair")
    ]
    if grouped:
        lines.extend(
            [
                "",
                "Source comparisons",
                "Repeated states may be copies. Resolve disagreement against original records.",
            ]
        )
        for number, item in enumerate(grouped, 1):
            lines.append(
                f'{number}. {item["owner"].replace("_", " ").title()} · {item["state"]} {cite(item["evidence"])}'
            )
            claims = defaultdict(list)
            for ref, label in item["observations"].items():
                claims[label].append(ref)
            for label, ids in claims.items():
                lines.append(f"  {label} {cite(ids)}")
            mixed = set(item["evidence"]) - item["observations"].keys()
            if mixed:
                lines.append(
                    f"  Multiple observations in one view · inspect separately {cite(mixed)}"
                )
    if report["comparisons_omitted"]:
        lines.append(f'{report["comparisons_omitted"]} additional comparisons omitted.')
    for conflict in report["alert_conflicts"]:
        lines.append(f'{conflict["challenge"]} {cite(conflict["evidence"])}')
    if not concerns and not report["priorities"] and not report["alert_conflicts"] and not report.get("specialist_followups"):
        lines.append(
            "No specific review priority was derived. Check coverage and source scope."
        )

    lines.extend(
        [
            "",
            "Observed scope",
            "Labels are local to this report. They identify observations, not confirmed victims.",
        ]
    )
    labels = defaultdict(dict)
    holdings = defaultdict(set)
    for sample in samples:
        for event in sample["reported_events"]:
            for field, value in (("host", event["entity"]), *event["subjects"].items()):
                if field not in {"host", "account", "program"}:
                    continue
                label = labels[field].setdefault(
                    value, f"{field.title()} {len(labels[field])+1}"
                )
                holdings[label].add(sample["evidence"])
    if not holdings:
        lines.append("No supported event rows identify the scope.")
    for label, ids in holdings.items():
        lines.append(f"{label} {cite(ids)}")

    lines.extend(["", "Event reconstruction and competing explanations"])
    sequences = browser_sequences.reconstruct(samples, include_scope=True, full=True)
    if report.get("traces"):
        lines.append(
            "Reported system traces · Verify service dependencies and clocks before inferring movement."
        )
        for i, trace in enumerate(report["traces"], 1):
            lines.append(f'Trace {i} · {trace["summary"]} {cite(trace["evidence"])}')
            for step in trace.get("observations", trace["steps"]):
                lines.append(f'  {step["description"]} {cite(step["evidence"])}')
            for check in trace.get("checks", ()):
                lines.append(f'  {check["summary"]} {cite(check["evidence"])}')
        if report["traces_omitted"]:
            lines.append(f'{report["traces_omitted"]} additional traces omitted.')
    if not sequences and not report.get("traces"):
        lines.append(
            "No supported cross-tab sequence. Obtain independent timestamps and identifiers."
        )
    for i, group in enumerate(sequences, 1):
        scope = "Provisional table" if group.get("inferred") else ", ".join(labels[k][v] for k, v in group["scope"])
        lines.append(
            f'{i}. {scope} · {group["binding"]} · {group["state"].replace("_", " ")} {cite(group["evidence"])}'
        )
        lines.append(group["detail"])
        for check in group.get("outcome_checks", ()):
            owner = check["owner"].replace("_", " ").title()
            lines.append(f'  {owner} · {check["summary"]} {cite(check["evidence"])}')
        if group["state"] == "disputed":
            lines.append(
                "Ordering withheld. Reconcile source records before treating these events as related."
            )
            continue
        for step in group["steps"]:
            lines.append(
                f'  {step["time"]} · {step["category"]} ({step["outcome"]}) {cite(step["evidence"])}'
            )
            row_label = "Provisional table rows" if group.get("inferred") else "Validated activity rows"
            for ref, numbers in step.get("activity_rows", {}).items():
                lines.append(f'    {row_label} {", ".join(map(str, numbers))} {cite([ref])}')
        if group["omitted"]:
            lines.append(
                f'{group["omitted"]} further event times omitted. Inspect the cited views.'
            )
        lines.append(
            "Test related activity against routine work or identifier reuse. Compare the original session and change records."
        )
        if any(s["category"] == "network" for s in group["steps"]):
            lines.append(
                "Network activity alone cannot establish a transfer. Check independent destination and delivery records."
            )
    lines.extend(["", "Specialist coverage"])
    for name, role in report["roles"].items():
        checks = [
            r
            for r in [role["skill"], *role["additional_skills"]]
            if r["executed"] and r["evidence"]
        ]
        lines.append(name.replace("_", " ").title())
        if role.get("unavailable_batches"):
            lines.append(f'  Unavailable batches · {role["unavailable_batches"]}')
        if role["evidence"] and report["packet_count"] == 1:
            lines.append(f'  {role["finding"]} {cite(role["evidence"])}')
        if not checks:
            lines.append("  No evidence-backed check. Additional inputs needed.")
        for run in checks:
            lines.append(
                f'  {run["name"].replace("_", " ")} · {run["status"]} {cite(run["evidence"])}'
            )
    lines.extend(
        [
            "",
            "Evidence index",
            "Numbers refer to retained case evidence. Capture times can differ from event times.",
        ]
    )
    for s in samples:
        ref = s["evidence"]
        lines.append(
            f'[{refs[ref]}] {UUID(ref)} · captured {s["when"]} · {s["table_stats"]["skipped"]} table rows skipped'
            + (f' ({s["table_stats"]["provisional"]} examined provisionally)' if s["table_stats"].get("provisional") else "")
        )
    return "\n".join(lines) + "\n"
