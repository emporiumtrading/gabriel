"""Escaped, script-free investigation report shared by Workbench and the pilot."""
import html
import json
from datetime import datetime, timezone


def handoff_label(request):
    return " → ".join(
        request[key].replace("_", " ").title() for key in ("sender", "recipient")
    )


def coverage_summary(report):
    """Count inventory observations once, never add overlapping projections."""
    group = next(
        (q for q in report.get("receipts", []) if q["stage"] == "inventory"), None
    )
    if not group or not group["rows"]:
        return ""
    sources = {}
    for index, row in enumerate(group["rows"], 1):
        name = row["stream"]
        item = sources.setdefault(name, dict(count=0, refs=[]))
        item["count"] += row["count"]
        item["refs"].append(str(index))
    ref = html.escape(group["ref"])
    out = [
        '<h2>Source coverage</h2><div class="sources"><table><thead><tr><th scope="col">Reported source</th><th scope="col">Records</th><th scope="col">'
        + ref
        + " rows</th></tr></thead><tbody>"
    ]
    for name, row in sorted(
        sources.items(), key=lambda item: (-item[1]["count"], item[0])
    ):
        out.append(
            f'<tr><th scope="row">{html.escape(name)}</th><td>{row["count"]:,}</td><td>{", ".join(row["refs"])}</td></tr>'
        )
    out.append(
        '</tbody></table></div><p class="quiet">Counts cover the displayed inventory groups. The other searches can include the same events.</p>'
    )
    check = next(
        (
            c
            for c in report.get("challenges", [])
            if c["name"] == "check_evidence_field_coverage"
        ),
        None,
    )
    if not check:
        out.append("<p>Field coverage was not measured for this inventory.</p>")
    else:
        requests = []
        for field, source in [
            ("mailrows", "mail delivery records with message references"),
            ("webrows", "web or proxy request logs"),
            ("zonerows", "download origin metadata"),
            ("auditrows", "file or share access audit records"),
            ("outrows", "network flow records with outbound bytes and destinations"),
        ]:
            if check["metrics"].get(field) == 0:
                requests.append("<li>" + source + "</li>")
        if requests:
            out.append(
                "<h2>Evidence still needed</h2><p>These fields were absent from the sample. Check collection and field mappings before requesting additional sources.</p><ul>"
                + "".join(requests)
                + "</ul>"
            )
    return "".join(out)


def render_paths(decision):
    """Explain each candidate separately. Support older stored reports."""
    labels = {
        "program_activity": (
            "Program flag",
            "Resource activity",
            "Initiated connection",
        ),
        "program_with_counter": (
            "Program flag",
            "Resource activity",
            "Initiated connection",
        ),
        "account_activity": (
            "Authentication event",
            "Resource or task activity",
            "Network activity",
        ),
        "connection_counter": ("Connection",),
    }
    kinds = decision.get("path_kinds", [])
    parts = []
    for i, path in enumerate(decision["paths"]):
        kind = kinds[i] if i < len(kinds) else None
        stages = labels.get(kind, ())
        counter = kind in ("program_with_counter", "connection_counter")
        refs = [html.escape(str(ref)) for ref in path]
        if kind == "shared_counter":
            parts.append(
                "<p>Counter "
                + refs[-1]
                + " overlaps multiple connections · "
                + ", ".join(refs[:-1])
                + ". It cannot corroborate one program path.</p>"
            )
            continue
        if not stages or len(refs) != len(stages) + int(counter):
            parts.append("<p>Linked evidence · " + " · ".join(refs) + "</p>")
            continue
        steps = [f"{stage} ({ref})" for stage, ref in zip(stages, refs)]
        parts.append("<p>" + " → ".join(steps) + "</p>")
        if counter:
            parts.append(
                f"<p>Supporting outbound counter · {refs[-1]}. Content and recipient ownership remain unverified.</p>"
            )
        if kind == "account_activity":
            parts.append(
                "<p>Authentication may have failed. Verify the session before linking these events to a person.</p>"
            )
    if kinds:
        parts.append(
            "<p>Each candidate stands separately. Shared labels and timing alone cannot prove causation.</p>"
        )
    return "".join(parts)


def closing_summary(report):
    from .hunt_brief import PRIORITIES, citation

    if not report.get("closing_review"):
        if "closing_review" in report:
            return "<p>Closing review unavailable. Use the evidence checks below.</p>"
        return ""
    e = lambda text: html.escape(str(text))
    views = report["closing_review"]["selections"]
    chosen = views["decision"]
    out = ["<h2>Gabriel · closing review</h2>"]
    if report.get("replayed"):
        out.append(
            "<p>Recorded recommendations are advisory. The tables support the citations but cannot verify who made the selections.</p>"
        )
    out.append("<p><strong>" + e(PRIORITIES[chosen["priority"]]) + "</strong></p>")
    if (
        report["disposition"]["priority"] == "prompt_review"
        and chosen["priority"] != "prompt_review"
    ):
        out.append(
            "<p>The evidence still warrants prompt review despite the recommendation.</p>"
        )
    elif (
        chosen["priority"] == "prompt_review"
        and report["disposition"]["priority"] != "prompt_review"
    ):
        out.append(
            "<p>The evidence checks do not corroborate this escalation. Verify the connection and its timing.</p>"
        )
    elif (
        chosen["priority"] == "verify_source"
        and report["disposition"]["priority"] == "investigate"
    ):
        out.append(
            "<p>The targeted investigation remains open while the source is checked.</p>"
        )
    out.append("<p>" + e(chosen["finding"]) + ".</p><ul>")
    for ref in chosen["references"]:
        out.append("<li>" + e(citation(report, ref)) + "</li>")
    out.append(
        "</ul><p><strong>Alternative explanation</strong> "
        + e(chosen["alternative"])
        + "</p>"
    )
    out.append(
        "<p><strong>"
        + e(chosen["owner"].replace("_", " ").title())
        + "</strong> · "
        + e(chosen["action"])
        + "</p>"
    )
    out.append("<details><summary>Independent specialist recommendations</summary>")
    for speaker, label in (
        ("lead", "Incident Scoping"),
        ("challenge", "DFIR Evidence"),
    ):
        view = views[speaker]
        out.append(
            "<p><strong>"
            + label
            + "</strong> · "
            + e(PRIORITIES[view["priority"]])
            + " · "
            + e(", ".join(view["references"]))
            + "</p><p>"
            + e(view["alternative"])
            + " "
            + e(view["action"])
            + "</p>"
        )
    out.append("</details>")
    return "".join(out)


def render_findings(report):
    from gabriel.identity import adaptive_skills
    def e(x):
        return html.escape(str(x))

    out = ["<h2>Assessment · " + e(report.get("assessment", "Incomplete")) + "</h2>"]
    out.append(closing_summary(report))
    if decision := report.get("disposition"):
        out.append(
            "<h2>Review priority · "
            + e(decision["priority"].replace("_", " "))
            + "</h2>"
        )
        if decision["incomplete"]:
            out.append(
                "<p>Investigation incomplete. Unanswered questions may change this assessment.</p>"
            )
        out.append("<p>" + e(decision["basis"]) + "</p>")
        out.append(render_paths(decision))
        if decision["path_count"] > len(decision["paths"]):
            out.append(
                "<p>Showing five of "
                + e(decision["path_count"])
                + " candidate paths.</p>"
            )
        for field, label in (
            ("alternative", "Alternative explanation"),
            ("impact", "Impact"),
            ("next_step", "Next verification"),
        ):
            out.append(
                "<p><strong>" + label + "</strong> " + e(decision[field]) + "</p>"
            )
    out.append(adaptive_skills.render(report))
    if report.get("inherited"):
        out.append(
            f"<p>Continued review · {int(report['inherited'])} previously verified tables · "
            f"{len(report['receipts'])-int(report['inherited'])} new tables. "
            "Earlier observations may predate the current session.</p>"
        )
    for item in report.get("exchanges", []):
        if item.get("recipient_skills") == [
            "compare_recurring_peer_groups"
        ] and item.get("links"):
            out.append(
                "<h2>Resource activity before recurring traffic</h2><p>"
                + e(item["finding"])
                + "</p>"
            )
            for link in item["links"]:
                out.append("<p>" + e(" · ".join(link)) + "</p>")
            out.append("<p>" + e(item["reply"]) + "</p>")
    if report.get("focus_history"):
        out.append(
            "<h2>Follow-ups linked to specialist citations</h2><p>These checks used previously cited rows. A citation adds no independent evidence.</p>"
        )
        for check in report["focus_history"]:
            out.append(
                "<p>"
                + e(
                    check["ref"]
                    + " · "
                    + check["recipient"].replace("_", " ").title()
                    + " · cited by "
                    + ", ".join(
                        role.replace("_", " ").title() for role in check["reviewers"]
                    )
                )
                + "</p>"
            )
    if report.get("live_handoffs"):
        from .hunt_followup import outcomes

        answers = outcomes(
            report["receipts"], report.get("check_sources", {}), report["live_handoffs"]
        )
        checks = {
            c["evidence"][-1]: c
            for c in report["challenges"]
            if "new_matches" in c["metrics"] and c["evidence"]
        }
        out.append("<h2>Specialist requests before each check</h2>")
        if report.get("replayed"):
            out.append(
                "<p>Recorded preferences are advisory. The tables establish the completed checks, not who proposed them.</p>"
            )
        for turn in report["live_handoffs"]:
            n = turn["size"]
            out.append(
                f"<p><strong>Q{n}</strong> · "
                + e(turn["owner"].replace("_", " ").title())
                + " returned "
                + e(turn["matches"])
                + " new matches.</p><ul>"
            )
            for sender, requested in turn["requests"].items():
                text = (
                    "review unavailable"
                    if requested == "unavailable"
                    else "requested " + requested.replace("_", " ").title()
                    if requested
                    else "no further request"
                )
                if (n, requested) in answers:
                    source, answer = answers[n, requested]
                    text += f" for {source}"
                    if not answer:
                        text += " · no dedicated check recorded"
                    elif not report["receipts"][int(answer[1:]) - 1]["rows"]:
                        text += f" · {answer} returned no rows"
                    else:
                        text += f" · checked in {answer}"
                        if answer in checks:
                            text += f" · new matches {checks[answer]['metrics']['new_matches']}"
                out.append(
                    "<li>"
                    + e(sender.replace("_", " ").title() + " · " + text)
                    + "</li>"
                )
            out.append(
                f"</ul><p><strong>Q{n+1}</strong> · "
                + e(turn["selected"].replace("_", " ").title())
                + " completed the next check"
                + (" (only available check)." if len(turn["offered"]) == 1 else ".")
                + "</p>"
            )
    if report.get("returned_reviews"):
        from .hunt_reasoning import render_opinions

        out.append(
            "<h2>Specialist reassessments</h2><p>On-device suggestions after follow-up. "
            "The references identify comparisons, not verified conclusions.</p>"
        )
        for item in report["returned_reviews"]:
            out.append(
                render_opinions(item["sources"], [item["review"]], heading=False)
            )
    if report.get("proposed"):
        out.append(
            "<h2>Unresolved questions</h2><p>Derived from the saved tables. No new search has been made for these questions.</p>"
        )
        for request in report["proposed"]:
            if request.get("reviewers"):
                out.append(
                    "<p>Prior citation · "
                    + e(
                        ", ".join(
                            role.replace("_", " ").title()
                            for role in request["reviewers"]
                        )
                    )
                    + "</p>"
                )
            out.append(
                "<p><strong>"
                + e(handoff_label(request))
                + "</strong> · "
                + e(", ".join(request["evidence"]))
                + "</p><p>"
                + e(request["question"])
                + "</p>"
            )
    out.append(coverage_summary(report))
    if report.get("timeline_status") in ("deferred", "unavailable"):
        out.append(
            "<p>Some adjacent comparisons remain unreviewed. "
            + (
                "Gabriel ended the review."
                if report["timeline_status"] == "deferred"
                else "The local reviewer was unavailable."
            )
            + "</p>"
        )
    if report.get("local_comparisons"):
        out.append(
            "<h2>Gabriel · on-device comparisons</h2><p>Gabriel chose the event types, shared label and time window. Counts describe possible predecessors on the same device. Competing matches within 15 minutes count as ambiguous even for a narrower test. These labels cannot establish identity or causation.</p>"
        )
        review = report.get("comparison_review", {})
        for result in review.get("current", report["local_comparisons"]):
            out.append(
                "<p><strong>Test from Q"
                + e(result["checkpoint"])
                + " · evidence through Q"
                + e(result.get("through", result["checkpoint"]))
                + "</strong> · "
                + e(result["earlier"])
                + " → "
                + e(result["later"])
                + " within "
                + e(result["seconds"])
                + " seconds by "
                + e(result["field"])
                + " · "
                + e(result["matched"])
                + " unique, "
                + e(result["ambiguous"])
                + " ambiguous, "
                + e(result["unmatched"])
                + " unmatched.</p>"
            )
            if any(result.get("changes", {}).values()):
                changes = result["changes"]
                out.append(
                    "<p>Updated evidence · "
                    + e(changes["withdrawn"])
                    + " prior links withdrawn, "
                    + e(changes["resolved"])
                    + " gaps resolved to a single candidate, "
                    + e(changes["contested"])
                    + " gaps with competing candidates, "
                    + e(changes["added"])
                    + " additional rows.</p>"
                )
                for item in result["revisions"]:
                    label = {
                        "withdrawn": "Prior link withdrawn",
                        "resolved": "New candidate",
                        "contested": "Multiple candidates",
                    }[item["change"]]
                    out.append(
                        "<p>"
                        + label
                        + " for "
                        + e(item["ref"])
                        + " · earlier candidates "
                        + e(", ".join(item["before"]) or "none")
                        + " · current examples "
                        + e(", ".join(item["after"]))
                        + "</p>"
                    )
            for pair in result["examples"]:
                out.append("<p>" + e(" → ".join(pair)) + "</p>")
        if extended := review.get("extended"):
            from .hunt_brief import citation

            out.append(
                "<h3>Extended timelines</h3><p>Showing the longest route for up to five of "
                + e(extended["terminal_count"])
                + " endpoints. Each step shares the device and label with its predecessor. "
                "Timing alone cannot establish cause, identity or compromise.</p>"
            )
            for path in extended["paths"]:
                out.append(
                    "<h4>"
                    + e(path["field"].title())
                    + " · "
                    + e(len(path["stages"]))
                    + " groups</h4>"
                )
                if path["tied"]:
                    out.append(
                        "<p>Other routes have the same length. This is one possible order.</p>"
                    )
                out.append("<ol>")
                for i, (stage, ref) in enumerate(
                    zip(path["stages"], path["references"], strict=True)
                ):
                    gap = (
                        f" · {path['gaps'][i-1]} seconds after the preceding group"
                        if i
                        else ""
                    )
                    out.append(
                        "<li>"
                        + e(stage + gap)
                        + "<br>"
                        + e(citation(report, ref))
                        + "</li>"
                    )
                out.append("</ol>")
        if review.get("chain_count"):
            out.append(
                "<h3>Candidate sequences · "
                + e(review["chain_count"])
                + "</h3><p>Showing up to five. Both comparisons share the middle record and label type. Check session identity, clock alignment and authorized activity before drawing conclusions.</p>"
            )
            for chain in review["chains"]:
                out.append(
                    "<p>"
                    + e(chain["field"])
                    + " · "
                    + " → ".join(
                        e(kind) + " (" + e(ref) + ")"
                        for kind, ref in zip(chain["stages"], chain["references"])
                    )
                    + "</p>"
                )
    if report.get("supervision"):
        out.append(
            "<h2>Gabriel · investigation decisions</h2><p>Gabriel prioritizes approved views and checks. Specialists evaluate the evidence locally.</p>"
        )
        for decision in report["supervision"]:
            out.append(
                "<p>"
                + e(decision["selected"])
                + " · "
                + str(len(decision["options"]))
                + " options</p>"
            )
            if brief := decision.get("brief"):
                out.append(
                    "<details><summary>On-device hypotheses · unverified</summary>"
                )
                for field, label in (
                    ("hypothesis", "Hypothesis"),
                    ("alternative", "Alternative"),
                    ("test", "Question"),
                ):
                    out.append(
                        "<p><strong>" + label + "</strong> " + e(brief[field]) + "</p>"
                    )
                out.append("</details>")
    if report.get("replayed"):
        out.append(
            "<p>Offline replay of saved receipts. No new search was submitted.</p>"
        )
    for text in report.get("observations", []):
        out.append("<p>" + e(text) + "</p>")
    if report.get("scope"):
        out.append(
            "<h2>Devices and account labels</h2><p>These devices have review leads. This list does not establish compromise. Account labels apply only to the cited rows. Rows are numbered from 1 within each search receipt.</p>"
        )
        for entity in report["scope"]:
            out.append(
                "<details><summary>"
                + e(entity["device"])
                + " · "
                + e(", ".join(k.replace("_", " ") for k in entity["observations"]))
                + "</summary>"
            )
            for title, field in [
                ("Observations", "observations"),
                ("Account labels", "labels"),
            ]:
                out.append("<p><strong>" + title + "</strong></p>")
                if not entity[field]:
                    out.append("<p>No usable labels on these rows.</p>")
                for key, refs in entity[field].items():
                    name = key.replace("_", " ") if field == "observations" else key
                    out.append("<p>" + e(name) + " · " + e(", ".join(refs)) + "</p>")
            out.append("</details>")
    if report.get("challenges"):
        out.append(
            "<h2>Competing explanations</h2><p>Local comparisons use sampled group endpoints. A missing match cannot exclude activity.</p>"
        )
        for challenge in report["challenges"]:
            out.append(
                "<details open><summary>"
                + e(challenge["question"])
                + "</summary><p class=quiet>"
                + e(
                    challenge["role"].replace("_", " ").title()
                    + " · "
                    + ", ".join(challenge["evidence"])
                )
                + "</p><p>"
                + e(challenge["finding"])
                + "</p><p>"
                + e(challenge["challenge"])
                + "</p></details>"
            )
    if report.get("surface"):
        surface = report["surface"]
        out.append(
            "<details open><summary>Interface coverage · "
            + str(surface["views"])
            + " views</summary><p>"
            + e(surface["limits"])
            + "</p><p>"
            + e(
                f"{surface['controls']} controls seen · {surface.get('component_controls', 0)} in open components · {surface.get('accessible_names', 0)} names verified by accessibility snapshot · {surface['interactions']} interactions · {surface['verified_changes']} visible changes · {surface['remaining_links']} eligible links pending"
            )
            + "</p>"
        )
        for view in surface["inspections"]:
            counts = ", ".join(
                f"{v} {k}" for k, v in sorted(view["kind_counts"].items())
            )
            out.append(
                "<details><summary>View "
                + e(view["view"])
                + " · "
                + e(counts)
                + "</summary><p>"
                + e(" · ".join(view["sections"]) or "No recognized section labels")
                + "</p><p>"
                + e(f"{view['tables']} tables · {view['frames']} frames excluded")
                + "</p></details>"
            )
        out.append("</details>")
    if report.get("correlation"):
        c = report["correlation"]
        out.append(
            "<h2>Incident scoping · correlate system events</h2><p>"
            + e(
                f"{c['pairs']} pairs of groups on the same device within five minutes across {', '.join(c['evidence'])}. Groups can overlap or describe the same event."
            )
            + "</p>"
        )
    for request in report.get("requests", []):
        out.append(
            "<h2>"
            + e(handoff_label(request))
            + "</h2><p>"
            + e(
                ", ".join(request["evidence"])
                + " · "
                + request["question"]
                + " · "
                + (request["answer"] or "Unanswered")
            )
            + "</p>"
        )
    if report.get("chronology"):
        out.append("<h2>Source timestamps · UTC · clock offsets unverified</h2>")
        for item in report["chronology"]:
            out.append(
                "<p>"
                + e(
                    item["ref"]
                    + " · "
                    + datetime.fromtimestamp(item["time"], timezone.utc).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                    + " · "
                    + item["device"]
                    + " · "
                    + item["description"]
                )
                + "</p>"
            )
    for text in report["gaps"]:
        out.append('<p class="quiet">' + e(text) + "</p>")
    counts = {
        role: sum(
            bool(s["executed"] and s["evidence"])
            for s in [item["skill"], *item.get("additional_skills", [])]
        )
        for role, item in report["roles"].items()
    }
    out.append(
        f"<h2>Specialists · {sum(n > 0 for n in counts.values())} of {len(counts)} "
        f"ran evidence-linked skills ({sum(counts.values())} calls)</h2>"
    )
    for role, item in report["roles"].items():
        skill = item["skill"]
        runs = counts[role]
        label = (
            ("Ran " if skill["executed"] else "Skipped ")
            + skill["name"].replace("_", " ")
            + " · "
            + skill["status"].replace("_", " ")
        )
        metrics = " · ".join(
            k.replace("_", " ") + " " + str(v) for k, v in skill["metrics"].items()
        )

        out.append(
            "<details><summary>"
            + e(role.replace("_", " ").title())
            + " · "
            + e(", ".join(item["evidence"]) or "abstained")
            + " · "
            + e(
                f"{runs} local skill" + ("s" if runs != 1 else "")
                if runs
                else "No skill ran · " + skill["status"].replace("_", " ")
            )
            + "</summary><p><strong>"
            + e(label)
            + "</strong><br>"
            + e(
                metrics + " · " + ", ".join(skill["evidence"])
                if skill["executed"]
                else "Required facts unavailable"
            )
            + "</p><p>"
            + e(item["finding"])
            + " "
            + e(item["challenge"])
            + " Confidence: "
            + e(item["confidence"])
            + "</p>"
        )
        for extra in item.get("additional_skills", []):
            label = (
                extra["name"].replace("_", " ")
                + " · "
                + extra["status"].replace("_", " ")
            )
            detail = " · ".join(
                k.replace("_", " ") + " " + str(v) for k, v in extra["metrics"].items()
            )
            out.append(
                "<p><strong>"
                + e(label)
                + "</strong> · "
                + e(", ".join(extra["evidence"]))
                + "<br>"
                + e(detail)
                + "</p>"
            )
        out.append("</details>")
    out.append(
        "<h2>Handoffs</h2><p>Matching rows connect checks on the same sample. They do not provide independent confirmation.</p>"
    )
    for item in report.get("exchanges", []):
        out.append(
            "<details><summary>"
            + e(handoff_label(item))
            + " · "
            + e(item.get("status", "unverified"))
            + "</summary>"
        )
        if item.get("question"):
            out.append("<p><strong>" + e(item["question"]) + "</strong></p>")
        out.append(
            "<p>"
            + e(item["finding"])
            + "</p><p class=quiet>Sent · "
            + e(", ".join(item.get("sender_evidence", item["evidence"])))
            + "</p>"
        )
        skills = ", ".join(item.get("recipient_skills", [])).replace("_", " ")
        out.append(
            "<p>"
            + e(item["reply"])
            + "</p><p class=quiet>"
            + e(skills or "No linked skill result")
            + " · "
            + e(", ".join(item.get("recipient_evidence", [])) or "No linked receipt")
            + "</p>"
        )
        for link in item.get("links", []):
            out.append("<p>" + e(" · ".join(link)) + "</p>")
        out.append("</details>")
    out.append("<h2>Search receipts · UTC</h2>")
    for q in report["receipts"]:
        out.append(
            "<details><summary>"
            + e(q["ref"] + " · " + q["stage"] + " · " + q["at"])
            + "</summary><pre>"
            + e(json.dumps(q["rows"], indent=2))
            + "</pre><p>"
            + e(q["query"])
            + "</p><small>"
            + e(q["digest"])
            + "</small></details>"
        )
    if report.get("specialist_opinions"):
        from .hunt_reasoning import render_opinions

        out.append(
            render_opinions(report["specialist_sources"], report["specialist_opinions"])
        )
    return "".join(out)
