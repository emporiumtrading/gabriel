"""Synthetic-only line protocol for channel_trial.mjs. No browser or provider."""
import json
import sys
from hashlib import sha256
from uuid import uuid4

from gabriel.identity.device_review import BRANCH_CHECKS
from gabriel.identity.console_orientation import orient
from gabriel.identity.investigation_report import build
from gabriel.identity.local_investigation import LocalRoom


def serve(room):
    refs = []
    leads = []
    trace_history = []
    mapping_history = []
    token_history = []
    audit_history = []
    for line in sys.stdin:
        req = json.loads(line)
        tab = req["tab"]
        op = req["op"]
        if op == "extended":
            room.approve_extended_lease(tab)
            result = True
        elif op == "review":
            content = req["content"]
            digest = sha256(content.encode()).hexdigest()
            ref = str(uuid4())
            refs.append(ref)
            orientation = orient(
                req["survey"],
                case_id=room.case,
                evidence_id=ref,
                evidence_digest=digest,
                source_url=req["url"],
                automatic=True,
            )
            args = dict(
                lease=tab,
                evidence=ref,
                digest=digest,
                when="2026-02-01T17:00:00Z",
                content=content,
                orientation=orientation,
                survey=req["survey"],
            )
            if room.queue:
                plan = room.plan(room.case, [], **args)
                orientation["supervision"] = plan
                leads.append([plan["focus"], plan["lead"]])
            result = dict(investigation_views=room.record(room.case, **args))
            brief = room.report["incident_brief"] or {}
            if room.report["token_reviews"]:
                state = room.report["token_reviews"][0]["code"]
                if not token_history or token_history[-1][1] != state:
                    token_history.append([len(refs),state,brief["action"]])
            for group in brief.get("sequences", []):
                if not group.get("inferred"):
                    continue
                state = group["mapping_check"]
                if not mapping_history or mapping_history[-1]["state"] != state:
                    mapping_history.append(dict(
                        view=len(refs), state=state, steps=len(group["steps"]),
                        tests=len(room.report["timing_checks"]),
                        cited=[refs.index(r)+1 for r in group["evidence"]],
                    ))
            checks = [x["state"] for x in room.report["authorization_checks"]]
            if (checks or audit_history) and (
                not audit_history or audit_history[-1][1] != checks
            ):
                audit_history.append([len(refs), checks])
            if room.report["traces"]:
                states = [x["state"] for x in room.report["traces"]]
                if not trace_history or trace_history[-1][1] != states:
                    trace_history.append([len(refs), states])
        elif op == "resume":
            from gabriel.identity.browser_review import pending_roles, pending_checks
            from gabriel.identity.local_investigation import coordinate, has_review

            prior = coordinate(room.case, room.samples)
            gaps = [role for role, row in prior["roles"].items() if not has_review(row)]
            pending = pending_roles(prior)
            room.close()
            fresh = LocalRoom(room.case)
            try:
                origin = "https://next.invalid/"
                links = [origin + "timeline", origin + "evidence"]
                capture = dict(
                    lease=str(uuid4()), evidence=str(uuid4()), digest="a" * 64,
                    when="2026-02-02T17:00:00Z", content="Overview",
                    orientation=dict(source_url=origin+"overview",
                                     reported_page_candidates=[],
                                     read_only_candidates=links, read_only_candidate_count=2),
                    survey=dict(title="Index", headings=[]),
                )
                plan = fresh.plan(room.case, gaps, pending=pending, comparisons=pending_checks(prior), **capture)
                capture["orientation"]["supervision"] = plan
                order = fresh.record(room.case, **capture)
                assert not fresh.report["deliveries"] and not fresh.report["priorities"]
                assert not fresh.report["incident_brief"] and not fresh.report["timing_checks"]
                assert all(ref not in json.dumps(fresh.report) for ref in refs)
                result = dict(lead=plan["lead"], pending=plan.get("pending", []),
                              check=plan.get("resume_check"),
                              first=order[1].split("/")[-1])
            finally:
                fresh.close()
        elif op == "hints":
            result = room.pending_routes(tab)
        elif op == "authorize":
            room.authorize(tab, req["url"])
            result = True
        elif op == "report":
            report = room.read(room.case, refs)
            advice = report.get("device_reviews", {})
            brief = report["incident_brief"] or {}
            result = dict(
                ready=sum(
                    x["state"] == "ready" for x in advice.get("results", {}).values()
                ),
                pending=sum(
                    advice.get(k, 0)
                    for k in (
                        "pending",
                        "inquiry_pending",
                        "challenge_pending",
                        "handoff_pending",
                    )
                ),
                decisions=leads,
                token_history=token_history,
                identity_assessments=[
                    dict(choice=t.get("recommendation"), agreement=t.get("agreement"),
                         followup=t.get("followup_owner"),cited=[refs.index(r)+1 for r in t["evidence"]])
                    for t in report["token_reviews"]
                ],
                later_attempts=[
                    dict(state=a["state"], cited=[refs.index(r)+1 for r in a["evidence"]])
                    for t in report["token_reviews"] if (a := t.get("later_attempt"))
                ],
                token_reviews=[
                    dict(code=t["code"], cited=[refs.index(r)+1 for r in t["evidence"]])
                    for t in report["token_reviews"]
                ],
                token_routes=[
                    [refs.index(v["evidence"])+1,plan["token_review"],plan["lead"]]
                    for v in report["sources"]
                    if (plan := (v.get("routing") or {}).get("supervision",{})).get("token_review")
                ],
                token_skills=[
                    [refs.index(ref)+1 for ref in skill["evidence"]]
                    for role in [report["roles"]["identity_access"]]
                    for skill in [role["skill"], *role["additional_skills"]]
                    if skill["executed"] and skill["name"]=="detect_suspicious_token_usage"
                ],
                path_returns=[
                    dict(owner=q["recipient"],result=q["return_review"]["state"],
                         returned=refs.index(q["returned"])+1)
                    for q in advice.get("followups", ()) if "observation_evidence" in q and "return_review" in q
                ],
                fields=[
                    dict(comparison=c["comparison"],state=c["state"],cited=[refs.index(r)+1 for r in c["evidence"]])
                    for d in report.get("deliveries", ()) for c in d.get("field_checks",())
                ],
                path_inquiries=[
                    dict(owner=q["recipient"], routine=q["routine"], concern=q["concern"],
                         question=q["step"], citations=[[refs.index(ref)+1 for ref in group]
                         for group in q["observation_evidence"]])
                    for q in advice.get("inquiries",()) if "observation_evidence" in q
                ],
                identity_citations=[
                    refs.index(r) + 1
                    for r in advice.get("results", {})
                    .get("identity_access", {})
                    .get("evidence", [])
                ],
                audit_history=audit_history,
                review_failures={
                    role: x.get("reason", "unknown")
                    for role, x in advice.get("results", {}).items()
                    if x["state"] == "unavailable"
                },
                unavailable=[
                    role
                    for role, x in advice.get("results", {}).items()
                    if x["state"] != "ready"
                ],
                trace_history=trace_history,
                mapping_history=mapping_history,
                branch_reviews={
                    role: dict(checks=binding[0]["checks"],
                               cited=[refs.index(r)+1 for r in advice["results"][role]["evidence"]])
                    for role,binding in (room.reviews.origins.items() if room.reviews else ())
                    if any(c in BRANCH_CHECKS.values() for c in binding[0]["checks"])
                },
                traces=[
                    dict(
                        state=t["state"],
                        owner=t["owner"],
                        cited=[refs.index(r) + 1 for r in t["evidence"]],
                        steps=[
                            dict(
                                parent=s["parent"],
                                category=s["category"],
                                outcome=s["outcome"],
                                cited=[refs.index(r) + 1 for r in s["evidence"]],
                            )
                            for s in t["steps"]
                        ],
                    )
                    for t in report["traces"]
                ],
                tests=[
                    dict(
                        result=x["result"],
                        revision=x.get("revision", False),
                        followup=x.get("followup"),
                        peer=x.get("peer"),
                        reviewer=x.get("reviewer"),
                        summary=x["summary"],
                        cited=[refs.index(r) + 1 for r in x["evidence"]],
                    )
                    for x in report["timing_checks"]
                ],
                coverage=report["view_coverage"],
                authorization_checks=[
                    dict(
                        state=x["state"],
                        requested=[refs.index(r) + 1 for r in x["requested"]],
                        returned=refs.index(x["returned"]) + 1,
                    )
                    for x in report["authorization_checks"]
                ],
                transfer_records=[
                    dict(
                        positions={
                            str(refs.index(k) + 1): v for k, v in d["positions"].items()
                        },
                        authority=d["authority"],
                        choice=d.get("recommendation"),
                    )
                    for d in report["deliveries"]
                    if "positions" in d
                ],
                linked_access=[
                    dict(state=link["state"],steps=link["trace_steps"],
                         timeline=[dict(time=t["time"],description=t["description"],
                                        cited=[refs.index(r)+1 for r in t["evidence"]])
                                   for t in link["timeline"]],
                         cited=[refs.index(r)+1 for r in link["evidence"]],
                         use=[refs.index(r)+1 for r in link["use_evidence"]])
                    for d in report["deliveries"] if (link:=d.get("identity_link"))
                ],
                trace_leads=[
                    dict(trace=d["trace_lead"]["trace"], steps=d["trace_lead"]["steps"],
                         cited=[refs.index(r)+1 for r in d["trace_lead"]["evidence"]])
                    for d in report["deliveries"] if "trace_lead" in d
                ],
                forensic_checks=room.reviews.origins["dfir_evidence"][0]["checks"]
                    if room.reviews and "dfir_evidence" in room.reviews.origins else [],
                dispositions=[
                    dict(choice=d["recommendation"], agreement=d["agreement"])
                    for d in report["deliveries"]
                    if "recommendation" in d
                ],
                deliveries=[d["state"] for d in report["deliveries"]],
                action=brief.get("action"),
                status=report["attack_status"],
                cited=[refs.index(r) + 1 for r in brief.get("evidence", [])],
                sequences=[
                    dict(
                        state=g["state"],
                        events=[(s["category"], s["outcome"]) for s in g["steps"]],
                    )
                    for g in brief.get("sequences", [])
                ],
                captures=refs,
                report=build(room.run_id, room.samples, report, len(refs)),
            )
        else:
            raise ValueError("Unexpected operation")
        print(json.dumps(result), flush=True)


if __name__ == "__main__":
    room = LocalRoom(uuid4())
    try:
        serve(room)
    finally:
        room.close()
