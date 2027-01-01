"""Rebuild a local review from case evidence without acquiring a browser lease."""
from html import escape
import json
from uuid import uuid5

from gabriel.identity.cases import iso
from gabriel.identity import token_review
from gabriel.identity.field_review import MAPPING_GUIDANCE, open_fields
from gabriel.identity.orientation_schema import RUN_PREFIX, VERSION
from gabriel.identity.evidence_store import EvidenceError
from gabriel.identity.local_investigation import (
    coordinate,
    ViewCoverage,
    interpret,
    update_views,
    has_review,
)
from gabriel.identity.service import AccessDenied, _audit, connection, identifier

# A user-supplied evidence label alone must never grant membership in a run.
BOUND = """
 FROM gabriel_identity.evidence_objects e
 WHERE e.organization_id=%s AND e.case_id=%s AND EXISTS (
 SELECT 1 FROM gabriel_identity.audit_events a WHERE a.organization_id=e.organization_id
 AND a.target_id=e.id AND a.event='browser.local_view_recorded')
"""


def read_view(service, conn, p, row):
    value = json.loads(service._verify(conn, row))
    parent = service._evidence(conn, p, row["parent_id"])
    obs = service._observation(conn, p, parent["ingestion_id"])
    lease = conn.execute(
        """SELECT id,case_id FROM gabriel_identity.browser_leases
        WHERE organization_id=%s AND id=%s""", (p.organization_id, obs["lease_id"])
    ).fetchone()
    if (not lease or lease["case_id"] != row["case_id"]
            or obs["state"] != "captured" or obs["evidence_id"] != parent["id"]
            or row["ingestion_id"] != uuid5(obs["id"], VERSION)
            or value["version"] != VERSION or value["case_id"] != str(row["case_id"])
            or value["evidence_id"] != str(parent["id"])
            or value["evidence_digest"] != parent["digest"]
            or service._captured_artifact(conn, p, obs, lease)["id"] != parent["id"]):
        raise EvidenceError("browser_review_binding_invalid")
    service._receipt(conn, p, obs)
    raw = service._verify(conn, parent)
    for item in (parent, row):
        service._custody(conn, p, item, "accessed")
    return interpret(str(row["case_id"]), str(lease["id"]), str(parent["id"]),
                     parent["digest"], iso(obs["observed_at"]).replace("+00:00", "Z"),
                     raw.decode("utf-8"), value, dict(title="", headings=[]))


def pending_roles(report):
    roles = [
        q["owner"] for q in report["priorities"]
        if not q.get("outcome_change") and q["state"] in {"check_scope", "gap", "prompt_review"}
    ]
    roles.extend(owner for _, owner in token_review.open_checks(report))
    for delivery in report["deliveries"]:
        if question := delivery.get("open_comparison"):
            roles.append(question["owner"])
        roles.extend(
            check["owner"] for check in delivery.get("field_checks", ())
            if check["state"] in {"conflict", "ambiguous"}
        )
    if report["alert_conflicts"]:
        roles.append("alert_triage")
    roles.extend(owner for owner, _, _ in open_fields(report).values())
    # Only the role can suggest a new visit. Prior findings never become live citations.
    roles.extend(item["owner"] for item in report.get("specialist_followups", ()))
    return list(dict.fromkeys(roles))


def pending_checks(report, addressed=()):
    checks = [
        q["comparison"] for group in report["deliveries"]
        if (q := group.get("open_comparison")) and q["owner"] not in addressed
    ]
    checks.extend(
        code for code, (owner, _, _) in open_fields(report).items()
        if owner not in addressed
    )
    checks.extend(code for code, owner in token_review.open_checks(report) if owner not in addressed)
    return list(dict.fromkeys(checks))


def previous_gaps(service, conn, p, case, run, *, pending=None, unvisited=None, comparisons=None, referrals=None, operations=None, peer_questions=None, pages=None, case_questions=None):
    # Replay whole runs newest first. Keep the existing total read budget,
    # including one sentinel row to detect a partial oldest run.
    rows = conn.execute(
        """WITH views AS (
            SELECT e.organization_id, e.id,
                   max(e.observed_at) OVER (PARTITION BY e.source_label) AS latest""" + BOUND +
        """ AND e.source_label<>%s
        )
        SELECT e.* FROM gabriel_identity.evidence_objects e
        JOIN views v ON (v.organization_id,v.id)=(e.organization_id,e.id)
        ORDER BY v.latest DESC, e.source_label, e.observed_at, e.id
        LIMIT 257 FOR UPDATE OF e""",
        (p.organization_id, case, RUN_PREFIX + run),
    ).fetchall()
    if not rows:
        from gabriel.identity.hunt_review import initial_gaps
        return initial_gaps(service, conn, p, case, pending=pending)

    from itertools import groupby

    partial = rows[-1]["source_label"] if len(rows) == 257 else None
    gaps = None
    addressed = set()
    seen_questions = set()
    seen_operations = set()
    seen_peers = set()
    for label, records in groupby(rows, key=lambda row: row["source_label"]):
        if label == partial:
            break
        samples = []
        coverage = ViewCoverage()
        for row in records:
            item = read_view(service, conn, p, row)
            coverage.add(item)
            samples = update_views(samples, item)
        states = {} if operations is not None else None
        anchors = {} if peer_questions is not None else None
        report = coordinate(str(case), samples, operation_states=states, peer_anchors=anchors)
        if anchors:
            for fingerprint, check in anchors.values():
                if not check or fingerprint in seen_peers:
                    continue
                seen_peers.add(fingerprint)
                if check["status"] in {"unobserved", "unconfirmed", "conflict"}:
                    peer_questions[fingerprint] = check["owner"]
        if case_questions is not None and pending is not None:
            case_questions.remember(case, samples, report, coverage.visited)
        if pages is not None:
            from gabriel.identity.route_learning import observed_pages
            for digest, role in observed_pages(samples, report).items():
                # A changed or unrecognized page supersedes an older mapping.
                pages.setdefault(digest, role)
            # An evicted recent visit must not revive an older guess.
            for visited in coverage.visited.values():
                for digest in visited:
                    pages.setdefault(digest, None)
        if states:
            # The newest complete observation of this exact operation wins.
            operations.update(key for key, unresolved in states.items()
                              if unresolved and key not in seen_operations)
            seen_operations.update(states)
        reviewed = {role for role, result in report["roles"].items() if has_review(result)}
        if gaps is None:
            # A missing skill on the latest run remains a gap even when an
            # earlier run executed it. Never merge facts across runs.
            gaps = [role for role in report["roles"] if role not in reviewed]
        if pending is None:
            break
        if referrals is not None:
            from gabriel.identity.referral_memory import recovered
            for key, answered in recovered(str(case), samples, report):
                if key not in seen_questions and not answered and key[0] not in addressed:
                    referrals.append(key)
                seen_questions.add(key)
        if comparisons is not None:
            for code in pending_checks(report, addressed):
                if code not in comparisons:
                    comparisons.append(code)
        roles = pending_roles(report)
        for role in roles:
            if role not in addressed and role not in pending:
                pending.append(role)
        if unvisited is not None:
            for role in coverage.summary()["roles"]:
                if role not in addressed and role not in unvisited:
                    unvisited.append(role)
        # A newer evidence-backed review supersedes older routing hints for
        # that specialty. It does not settle any individual incident.
        addressed.update(reviewed)
        if peer_questions is None and operations is None and pages is None and case_questions is None and addressed.issuperset(report["roles"]):
            break
    return gaps or []


def history(service, token, case_id, run_id, *, download=False):
    with connection(service._dsn) as conn:
        p = service._human(conn, token, content=True)
        case = service._case(conn, p, case_id)
        scope = (p.organization_id, case["id"])
        base = "/cases/" + str(case["id"])
        path = base + "/browser-reviews"
        body = f'<p><a href="{base}">Return to case</a></p>'
        if download and not run_id:
            raise AccessDenied("browser_review_not_accessible")
        if not run_id:
            rows = conn.execute(
                "SELECT e.source_label,max(e.observed_at) AS latest,count(*) AS total" + BOUND
                + " GROUP BY e.source_label ORDER BY latest DESC LIMIT 12", scope
            ).fetchall()
            body += ("<p>Latest 12 automatic investigations with recorded run IDs. "
                     "Manual captures and older ungrouped evidence remain in the case. "
                     "Opening a review does not connect a tab or contact a model.</p>")
            if not rows:
                return body + "<p>No automatic runs recorded yet.</p>"
            for row in rows:
                key = identifier(row["source_label"].removeprefix(RUN_PREFIX))
                body += (f'<p><a href="{path}/{key}">Review {iso(row["latest"])}</a>'
                         f' · {row["total"]} recorded views</p>')
            return body
        rows = conn.execute(
            "SELECT e.*" + BOUND
            + " AND e.source_label=%s ORDER BY e.observed_at,e.id LIMIT 257 FOR UPDATE OF e",
            (*scope, RUN_PREFIX + str(identifier(run_id)))
        ).fetchall()
        if not rows:
            raise AccessDenied("browser_review_not_accessible")
        body += f'<p><a href="{path}">All browser investigations</a></p>'
        if len(rows) > 256:
            if download:
                raise AccessDenied("browser_report_limit")
            return body + "<p>Review exceeds the 256 capture limit.</p>"
        samples = []
        coverage = ViewCoverage()
        try:
            for row in rows:
                item = read_view(service, conn, p, row)
                coverage.add(item)
                samples = update_views(samples, item)
        except EvidenceError:
            if download:
                raise AccessDenied("browser_report_unavailable") from None
            return body + "<p>Review unavailable. A required record could not be verified.</p>"
        report = coordinate(str(case["id"]), samples)
        from gabriel.identity.investigation_report import replay_questions
        report["assignment_status"] = replay_questions(str(case["id"]), samples, report)
        report["view_coverage"] = coverage.summary()
        if download:
            from gabriel.identity.investigation_report import build

            text = build(run_id, samples, report, len(rows))
            _audit(conn, "browser.investigation_report_generated", p, case["id"])
            return text
        body += f'<p><a href="{path}/{identifier(run_id)}/report">Download investigation report (.txt)</a></p>'
        _audit(conn, "browser.local_review_rebuilt", p, case["id"])
        return body + render(base, report, len(rows))


def render(base, report, count):
    from gabriel.identity import adaptive_skills
    from gabriel.identity.investigation_report import urgent_concerns, live_returns
    ids = [s["evidence"] for s in report["sources"]]

    def cites(refs):
        return " ".join(f'<a href="{base}/evidence/{identifier(ref)}">View {ids.index(ref)+1}</a>'
                        for ref in refs if ref in ids)

    roles = report["roles"]
    ran = sum(r["skill"]["executed"] for r in roles.values())
    body = (f'<h2>{ran} of {len(roles)} primary skills ran</h2>'
            f'<p>{len(ids)} views selected from {count} recorded captures. '
            'Rebuilt with current local rules. Coverage is partial and the run may still be active. '
            'Source authenticity and compromise remain unverified.</p>')
    if count > len(ids):
        body += "<p>Earlier views were replaced or omitted. A missing finding does not establish resolution.</p>"
    if coverage := report.get("view_coverage"):
        from gabriel.identity.investigation_report import coverage_text

        body += f"<p>{escape(coverage_text(coverage))}</p>"
    brief = report.get("incident_brief")
    concerns = urgent_concerns(report)
    if brief or concerns:
        body += "<h3>Investigation summary</h3>"
    if concerns:
        body += "<h4>Prompt review · Specialist concerns</h4>"
        for (name, statement), refs in concerns.items():
            owner = escape(name.replace("_", " ").title())
            evidence = cites([ref for ref in ids if ref in refs])
            body += f'<p><strong>{owner}</strong> · {escape(statement)} {evidence}</p>'
            body += f'<p>Alternative to check · {escape(roles[name]["challenge"])}</p>'
    if brief:
        body += f'<p><strong>{escape(brief["action"])}</strong> · {escape(brief["detail"])} {cites(brief["evidence"])}</p>'
        if brief["coverage_gap"]:
            body += "<p>Some telemetry is missing or stale. The timeline may be incomplete.</p>"
        for i, group in enumerate(brief["sequences"], 1):
            body += f'<h4>Group {i} · Same host and {escape(group["binding"])}</h4>'
            body += f'<p>{escape(group["detail"])} {cites(group["evidence"])}</p>'
            for check in group.get("outcome_checks", ()):
                owner = check["owner"].replace("_", " ").title()
                body += f'<p>{escape(owner)} · {escape(check["summary"])} {cites(check["evidence"])}</p>'
            if group["steps"]:
                body += "<ol>"
                for position, step in enumerate(group["steps"]):
                    if position == 6 and group["omitted"]:
                        body += f'</ol><p>{group["omitted"]} intervening event times in the downloaded report.</p><ol start="{7+group["omitted"]}">'
                    body += f'<li>{escape(step["time"])} · {escape(step["category"])} ({escape(step["outcome"])}) {cites(step["evidence"])}'
                    row_label = "Provisional table rows" if group.get("inferred") else "Validated activity rows"
                    for ref, numbers in step.get("activity_rows", {}).items():
                        body += f'<br>{row_label} {", ".join(map(str, numbers))} {cites([ref])}'
                    body += "</li>"
                body += "</ol>"
        if brief["omitted"]:
            body += f'<p>{brief["omitted"]} additional groups omitted.</p>'
    if report.get("peer_activity"):
        from gabriel.identity.browser_peers import lines as peer_lines
        body += "<h3>Cross-host activity</h3>"
        for statement, refs in peer_lines(report["peer_activity"]):
            body += f"<p>{escape(statement)} {cites(refs)}</p>"
        if report["peer_omitted"]:
            body += f'<p>{report["peer_omitted"]} additional endpoint groups omitted.</p>'
    if report.get("token_reviews"):
        body += "<h3>Token history</h3>"
        for item in report["token_reviews"]:
            body += f'<p>{escape(item["summary"])} {cites(item["evidence"])}</p><ol>'
            if item.get("model_review"):
                body += f'<li>{escape(item["model_review"])} {cites(item["evidence"])}</li>'
            if attempt := item.get("later_attempt"):
                body += f'<li>{escape(attempt["summary"])} {cites(attempt["evidence"])}</li>'
            for step in item["timeline"]:
                body += f'<li>{escape(step["time"])} · {escape(step["description"])} {cites(step["evidence"])}</li>'
            body += "</ol>"
        if report["token_reviews_omitted"]:
            body += f'<p>{report["token_reviews_omitted"]} additional token checks omitted.</p>'
    if report.get("deliveries"):
        body += "<h3>Transfer review</h3><p>Separate tabs may mirror one source. Verify provenance before concluding data loss.</p>"
        for entry in report["deliveries"]:
            body += f'<p>{escape(entry["summary"])} {cites(entry["evidence"])}</p>'
            for link in (entry.get("identity_link"), entry.get("operation_link")):
                if not link:
                    continue
                body += f'<p>{escape(link["summary"])} {cites(link["evidence"])}</p>'
                body += "<p>Linked observations · Equal timestamps do not establish order.</p><ul>"
                for step in link["timeline"]:
                    body += f'<li>{escape(step["time"])} · {escape(step["description"])} {cites(step["evidence"])}</li>'
                body += "</ul>"
            if lead := entry.get("trace_lead"):
                body += f'<p>{escape(lead["summary"])} {cites(lead["evidence"])}</p>'
            for check in entry.get("field_checks", ()):
                body += f'<p>{escape(check["summary"])} {cites(check["evidence"])}</p>'
            if question := entry.get("open_comparison"):
                body += f'<p>Open comparison · {escape(question["question"])} {cites(question["evidence"])}</p>'
            for ref, positions in entry.get("positions", {}).items():
                body += f'<p>Validated transfer records {", ".join(map(str, positions))} {cites([ref])}</p>'
        for followup in report.get("authorization_checks", ()):
            body += f'<p>Identity follow-up · {escape(followup["summary"])} {cites(followup["evidence"])}</p>'
        if report["deliveries_omitted"]:
            body += f'<p>{report["deliveries_omitted"]} additional transfer groups omitted.</p>'
    if report.get("traces"):
        body += "<h3>Reported system traces</h3><p>Verify service dependencies and clocks before inferring movement.</p>"
        for i, trace in enumerate(report["traces"], 1):
            body += f'<p>Trace {i} · {escape(trace["summary"])} {cites(trace["evidence"])}</p>'
            for step in trace.get("observations", trace["steps"]):
                body += (
                    f'<p>{escape(step["description"])} {cites(step["evidence"])}</p>'
                )
            for check in trace.get("checks", ()):
                body += f'<p>{escape(check["summary"])} {cites(check["evidence"])}</p>'
        if report["traces_omitted"]:
            body += f'<p>{report["traces_omitted"]} additional traces omitted.</p>'
    if report.get("timing_checks"):
        body += "<h3>Timing hypotheses</h3><p>A timing match alone does not establish cause or intent.</p>"
        for entry in report["timing_checks"]:
            body += f'<p>{escape(entry["summary"])} {cites(entry["evidence"])}</p>'
    if report.get("priorities"):
        body += "<h3>Review priorities</h3>"
        for entry in report["priorities"]:
            if entry.get("peer_comparison") or entry in report.get("timing_checks", ()):
                continue
            body += f'<p>{escape(entry["owner"].replace("_"," ").title())} · {escape(entry["summary"])} {cites(entry["evidence"])}</p>'
    if report.get("specialist_followups"):
        body += "<h3>Open specialist checks</h3>"
        for entry in report["specialist_followups"]:
            owner = entry["owner"].replace("_", " ").title()
            body += f'<p>{escape(owner)} · {escape(entry["summary"])}. {escape(entry["question"])} {cites(entry["evidence"])}</p>'
    body += adaptive_skills.render(report)
    for view in report["sources"]:
        if "prior_case_navigation_hint" in view.get("capabilities", ()):
            body += f'<p>Prior case navigation hint · A rediscovered link previously led to a specialist check. Verify its current contents. {cites([view["evidence"]])}</p>'
        plan = (view.get("routing") or {}).get("supervision")
        if plan:
            if plan.get("peer_check"):
                from gabriel.identity.browser_peers import assignment
                if task := assignment(plan):
                    body += f'<p>{escape(task)} {cites([view["evidence"]])}</p>'
            if plan.get("mapping") in MAPPING_GUIDANCE:
                body += f'<p>Field verification at capture · {MAPPING_GUIDANCE[plan["mapping"]]} {cites([view["evidence"]])}</p>'
            if plan.get("specialist_question"):
                from gabriel.identity.device_review import assignment_text
                body += f'<p>{escape(assignment_text(plan))} {cites([view["evidence"]])}</p>'
                if status := report.get("assignment_status", {}).get(view["evidence"]):
                    body += f'<p>{escape(status["summary"])} {cites(status["evidence"])}</p>'
            if plan.get("resume_question"):
                body += f'<p>Prior case question · {escape(plan["resume_question"])} {cites([view["evidence"]])}</p>'
            if plan.get("check_routing"):
                owners = ", ".join(role.replace("_", " ").title() for role in plan["check_owners"])
                body += f'<p>Follow-up by {escape(plan["check_routing"])} · Eligible specialists · {escape(owners)} {cites([view["evidence"]])}</p>'
            if plan.get("reviewed_preference"):
                body += "<p>Reviewed routing preference considered · " + escape(plan["reviewed_preference"].replace("_"," ")) + "</p>"
            label = (f'Gabriel · {plan["lead"].replace("_", " ").title()} → {plan["recipient"].replace("_", " ").title()}' if plan["lead"]
                     else "Gabriel · local rules used for this view")
            if plan.get("focus") == "none":
                label = "Gabriel · No specialist task identified for this view"
            if plan.get("pending"):
                label += " · Prior questions for " + ", ".join(role.replace("_"," ") for role in plan["pending"])
            body += f'<p>{escape(label)} · {len(plan["prior"])} previous gaps · {len(plan["gaps"])} current gaps {cites([view["evidence"]])}</p>'
    for item in report["alert_conflicts"]:
        body += f'<p class="notice">{escape(item["challenge"])} {cites(item["evidence"])}</p>'
    for name, role in roles.items():
        body += (f'<details><summary>{escape(name.replace("_", " ").title())} · '
                 f'{escape(role["skill"]["status"])}</summary>'
                 f'<p>{escape(role["finding"])} {cites(role["evidence"])}</p>'
                 f'<p>{escape(role["challenge"])}</p>')
        for skill in [role["skill"], *role["additional_skills"]]:
            metrics = ", ".join(f"{k.replace('_',' ')} {v}" for k,v in skill["metrics"].items())
            body += (f'<p>{escape(skill["name"].replace("_"," "))} · {escape(skill["status"])} '
                     f'{escape(metrics)} {cites(skill["evidence"])}</p>')
        body += "</details>"
    body += "<h2>Specialist handoffs</h2>"
    for summary, evidence in live_returns(report):
        body += f'<p>Live follow-up · {escape(summary)} {cites(evidence)}</p>'
    for item in report["exchanges"]:
        body += (f'<p>{escape(item["sender"])} → {escape(item["recipient"])} · '
                 f'{escape(item["reply"])} {cites(item["evidence"])}</p>')
    return body + "<h2>Selected evidence</h2><p>" + cites(ids) + "</p>"
