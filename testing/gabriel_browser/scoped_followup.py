"""Offline cross-tab exercise. Results contain no generated subject identifiers."""
import json
import sys
from time import monotonic, sleep
from uuid import uuid4

from gabriel.identity.local_investigation import LocalRoom


def trial(room, chain=False, restart=False):
    refs = []
    root = "https://desk.invalid/"
    subject, unrelated = ["unit-" + uuid4().hex[:8] for _ in range(2)]
    alert = "alarm-" + uuid4().hex[:8]

    def capture(tab, url, content, routes=None):
        refs.append(str(uuid4()))
        routes = routes or {}
        args = dict(lease=tab, evidence=refs[-1], digest="a"*64,
                    when="2026-01-02T00:00:00Z", content=content,
                    orientation=dict(source_url=url, reported_page_candidates=[],
                                     read_only_candidates=list(routes), candidate_roles=routes,
                                     read_only_candidate_count=len(routes)),
                    survey=dict(title="Inventory", headings=[]))
        if routes:
            args["orientation"]["supervision"] = room.plan(room.case, [], **args)
        return room.record(room.case, **args)

    def settled():
        until = monotonic() + 130
        while monotonic() < until:
            advice = room.read(room.case, refs)["device_reviews"]
            if not any(advice[k] for k in ("pending", "challenge_pending", "inquiry_pending", "handoff_pending")):
                return advice
            sleep(0.15)
        raise TimeoutError("Local reviewers did not settle")

    def notification(host):
        return f"\t\tHost\tAlert ID\tSeverity\tState\n\t{host}\t{alert}\tHigh\tOpen"

    pages, routes = {}, {}
    for order, host in enumerate((unrelated, subject)):
        for role, content in {
            "alert_triage": notification(host),
            "exposure_vulnerability": f"\t\tHost\tSeverity\tReachable\tMitigated\n\t{host}\tHigh\tYes\tNo",
            "detection_engineering": f"Host: {host}\nBenign detection trial: expected miss, observed match",
        }.items():
            url = root + f"docs/view-{order}" + uuid4().hex[:7]
            pages[url], routes[url] = content, role
    capture("alert", "https://first.invalid/alerts", notification(subject))
    advice = settled()
    choice = advice["results"]["alert_triage"]
    assert choice["state"] == "ready"
    available = capture("inventory", root+"overview", "Inventory", routes)[1:]
    plan = room.report["sources"][-1]["routing"]["supervision"]
    assert set(available) == set(pages)
    visits, returns = [], []
    if restart:
        from gabriel.identity.referral_memory import recovered

        assert plan["specialist_question"]["step"] == choice["step"]
        visit = room.pending_routes("inventory")[0]
        room.authorize("inventory", visit)
        capture("inventory", visit, pages[visit])
        memories = [key for key, answered in recovered(room.case, room.samples, room.report)
                    if not answered]
        assert len(memories) == 1
        old = room
        old.close()
        room = LocalRoom(old.case)
        previous = refs[:]
        refs.clear()
        try:
            # A new grant and a different origin. No old URL is available.
            origin = "https://new-desk.invalid/"
            options = {origin + "docs/view-" + uuid4().hex[:9]: role
                       for role in ("identity_access", routes[visit], "recovery_learning")}
            ref = str(uuid4())
            args = dict(lease="new", evidence=ref, digest="b"*64,
                        when="2026-01-03T00:00:00Z", content=notification(subject),
                        orientation=dict(source_url=origin+"overview", reported_page_candidates=[],
                                         read_only_candidates=list(options), candidate_roles=options,
                                         read_only_candidate_count=len(options)),
                        survey=dict(title="Inventory", headings=[]))
            decision = room.plan(room.case, [], referrals=memories, **args)
            args["orientation"]["supervision"] = decision
            refs.append(ref)
            ordered = room.record(room.case, **args)
            assert decision.get("resumed_referral") and decision["referral_basis"] == [ref]
            assert decision["specialist_question"]["step"] == choice["step"]
            assert not any(r in str(room.report) for r in previous)
            destination = ordered[1]
            assert options[destination] == routes[visit]
            room.authorize("new", destination)
            matching = next(url for url in pages if routes[url] == routes[visit] and subject in pages[url])
            capture("new", destination, pages[matching])
            advice = settled()
            q = next(q for q in advice["followups"] if q.get("returned") == refs[1]
                     and q["step"] == choice["step"])
            assert q["checks"] and q["return_review"] == dict(state="additional", evidence=refs)
            assert not any(r in str(advice) for r in previous)
            print(json.dumps(dict(question=q["step"], selected=decision["lead"],
                                  visited=options[destination], checks=q["checks"],
                                  citations=[refs.index(r)+1 for r in q["return_review"]["evidence"]],
                                  old_references_exposed=False)), flush=True)
        finally:
            room.close()
        return
    for _ in range(len(available)):
        pending = room.pending_routes("inventory")
        if not pending:
            break
        url = pending[0]
        assert url in available and url not in visits
        visits.append(url)
        room.authorize("inventory", url)
        capture("inventory", url, pages[url])
        advice = settled()
        returns = [q for q in advice["followups"] if q["sender"] == "alert_triage"
                   and q["step"] == choice["step"] and refs[0] in q["evidence"] and q.get("returned")]
        if any(q.get("checks") for q in returns):
            break
    rows = [dict(state=q.get("return_review", {}).get("state"),
                 cited=refs.index(q["returned"])+1, checks=q["checks"]) for q in returns]
    result = dict(question=choice["step"], lead=plan["lead"], visits=[routes[u] for u in visits],
                  returns=rows, challenges=[dict(step=c["step"], cited=[refs.index(r)+1 for r in c["evidence"]])
                                            for c in advice["challenges"] if c["sender"] == "alert_triage"])
    print(json.dumps(result), flush=True)
    assert [r["state"] for r in rows] == ["unlinked", "additional"]
    assert not rows[0]["checks"] and rows[1]["checks"]
    assert any(c["cited"] == [1, rows[1]["cited"]] for c in result["challenges"])
    assert all(rows[0]["cited"] not in c["cited"] for c in result["challenges"])

    if not chain:
        return

    anchor = [refs[0], returns[1]["returned"]]
    challenge = next(c for c in advice["challenges"] if c["evidence"] == anchor)
    audit = "https://review.invalid/"
    pages, routes = {}, {}
    for order, host in enumerate((unrelated, subject)):
        data = {
            "telemetry_health": f"\t\tHost\tLog source\tCoverage\n\t{host}\tEndpoint\tMissing",
            "identity_access": f"\t\tHost\tIdentity event\tAuthorized\n\t{host}\tPrivilege grant\tNo",
            "incident_scoping": (
                "\t\tComputer\tTimeGenerated\tAccountName\tEvent Type\tResult\n"
                f"\t{host}\t2026-01-01T05:42:01Z\tStaff-43\tProcess\tObserved"
            ),
            "dfir_evidence": (
                "\t\tEvent time\tEntity ID\tArtifact kind\tArtifact digest\tState\tIntegrity\tCustody\tRecord count\tClock state\tAuthorized\n"
                f"\t2026-01-01T01:00:00Z\t{host}\tMemory dump\t{uuid4().hex * 2}\tPresent\tMatch\tComplete\t2\tVerified\tYes"
            ),
        }
        for role, content in data.items():
            url = audit + f"docs/source-{order}" + uuid4().hex[:7]
            pages[url], routes[url] = content, role
    available = capture("review", audit + "overview", "Inventory", routes)[1:]
    assert set(available) == set(pages)
    visits, answers = [], []
    for _ in available:
        pending = room.pending_routes("review")
        if not pending:
            break
        url = pending[0]
        assert url in available and url not in visits
        visits.append(url)
        room.authorize("review", url)
        capture("review", url, pages[url])
        advice = settled()
        answers = [q for q in advice["followups"] if q.get("returned")
                   and all(q.get(k) == v for k, v in challenge.items())]
        if any(q.get("checks") for q in answers):
            break
    result = dict(
        reviewer=challenge["recipient"], visits=[routes[u] for u in visits],
        answers=[dict(state=q.get("return_review", {}).get("state"),
                      cited=refs.index(q["returned"])+1, checks=q["checks"]) for q in answers],
        handoffs=[dict(recipient=q["recipient"], cited=[refs.index(r)+1 for r in q["evidence"]])
                  for q in advice["handoffs"] if q["evidence"][:2] == anchor],
    )
    print(json.dumps(result), flush=True)
    assert [a["state"] for a in result["answers"]] == ["unlinked", "additional"]
    assert not answers[0]["checks"] and answers[1]["checks"]
    expected = [1, rows[1]["cited"], result["answers"][1]["cited"]]
    assert result["handoffs"] and all(h["cited"] == expected for h in result["handoffs"])


if __name__ == "__main__":
    room = LocalRoom(uuid4())
    try:
        trial(room, chain="--chain" in sys.argv, restart="--restart" in sys.argv)
    finally:
        room.close()
