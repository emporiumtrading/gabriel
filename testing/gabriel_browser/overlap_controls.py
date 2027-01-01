"""Check independent authorization decisions when the surrounding timeline is disputed."""
from hashlib import sha256
from uuid import uuid4

from gabriel.identity import browser_review, browser_sequences
from gabriel.identity.investigation_report import build
from gabriel.identity.local_investigation import LocalRoom, interpret, coordinate


def overlap(kind):
    host, account, trace, first, second = (uuid4().hex for _ in range(5))
    header = "\t\tTimeGenerated\tComputer\tAccountName\tEvent Type\tResult\tTrace ID\tOperation ID"
    def record(category, result, operation, user=account, minute=1):
        return f"\n\t2026-11-07T08:{minute:02}:00Z\t{host}\t{user}\t{category}\t{result}\t{trace}\t{operation}"

    success = record("Process", "Success", first)
    neighbor = record("Network", "Success", second)
    if kind == "accounts":
        neighbor = record("Process", "Success", second, uuid4().hex, 2)
    if kind == "elapsed":
        neighbor = record("Process", "Success", second, minute=28)
    if kind == "contradiction":
        neighbor = record("Process", "Blocked", first)
    if kind == "separate":
        neighbor = record("Process", "Success", second, minute=3)
    decision = success if kind != "unrelated" else record("Process", "Success", uuid4().hex)
    audit = header + "\tAuthorized"
    pages = {
        "events": header + success,
        "logs": header + neighbor,
        "audit": audit + decision + "\tNo",
        "policies": audit + (success if kind == "conflict" else neighbor) + "\tYes",
    }
    if kind == "contradiction":
        del pages["policies"]
    if kind == "correction":
        pages["logs"] = header.rsplit("\t", 1)[0] + record("Process", "Failure", first).rsplit("\t", 1)[0]
        del pages["policies"]
    if kind == "missing":
        del pages["events"]
    return pages, (host, account, trace, first, second)


def run(kind):
    case = str(uuid4())
    pages, keys = overlap(kind)
    samples = []
    refs = {}
    for name, content in pages.items():
        ref = refs[name] = str(uuid4())
        item = interpret(case, "0" if name in ("events", "logs") else "1",
                         ref, sha256(content.encode()).hexdigest(), "2026-11-08T12:00:00Z", content,
                         dict(source_url="https://desk.invalid/"+name, reported_page_candidates=[],
                              read_only_candidates=[], read_only_candidate_count=0),
                         dict(title="Operations", headings=[]))
        assert item["table_stats"] == {"accepted": 1, "skipped": 0}
        samples.append(item)
    for order in (samples, samples[::-1]):
        states = {}
        report = coordinate(case, order, operation_states=states)
        assert sum(states.values()) == int(kind == "conflict")
        findings = browser_sequences.reconstruct(order)
        checks = [c for f in findings for c in f.get("outcome_checks", ())]
        brief = report["incident_brief"] or {}
        codes = [c["outcome_change"] for c in checks]
        print(kind, brief.get("action"), codes)
        if kind in ("overlap", "accounts", "elapsed", "separate"):
            assert brief["action"] == "Prompt review" and sorted(codes) == ["approval_record", "denial_record"]
            assert set(brief["evidence"]) == {refs["events"], refs["audit"]}
            for c in checks:
                pair = ("events", "audit") if c["outcome_change"] == "denial_record" else ("logs", "policies")
                assert set(c["evidence"]) == {refs[n] for n in pair}
        elif kind == "conflict":
            assert codes == ["conflicting_records"] and brief["action"] == "Reconcile sources"
        else:
            assert "denial_record" not in codes and brief.get("action") != "Prompt review"
        if kind not in ("separate", "missing"):
            assert all(f["state"] == "disputed" and not f["steps"] for f in findings)
        text = build(uuid4(), order, report, len(order))
        html = browser_review.render("/case", report, len(order))
        assert not any(k in text or k in html for k in keys)
        if "denial_record" in codes:
            assert all("reported as unauthorized" in doc for doc in (text, html))


def replay():
    pages, keys = overlap("conflict")
    case = uuid4()

    def capture(room, name, body, memory):
        args = dict(lease="current", evidence=str(uuid4()), content=body,
                    digest=sha256(body.encode()).hexdigest(), when="2026-11-08T12:00:00Z",
                    orientation=dict(source_url=f"https://current.invalid/{name}",
                                     reported_page_candidates=[], read_only_candidates=[],
                                     read_only_candidate_count=0), survey=dict(title="Operations", headings=[]))
        args["orientation"]["supervision"] = room.plan(room.case, [], operations=memory, **args)
        room.record(room.case, **args)
        return args["evidence"]

    memory = set()
    room = LocalRoom(case)
    room.queue = None
    try:
        previous = [capture(room, name, body, memory) for name, body in pages.items()]
        states = {}
        coordinate(room.case, room.samples, operation_states=states)
        memory.update(key for key, pending in states.items() if pending)
        assert len(memory) == 1
    finally:
        room.close()
    for same_case, same_operation in ((False, True), (True, False), (True, True)):
        room = LocalRoom(case if same_case else uuid4())
        room.queue = None
        try:
            event = pages["events"] if same_operation else pages["events"].replace(keys[3], uuid4().hex)
            current = capture(room, "events", event, memory)
            questions = [q for q in room.report["event_questions"] if q.get("resumed_operation")]
            if not same_case or not same_operation:
                assert not questions
                continue
            assert len(questions) == 1 and questions[0]["evidence"] == [current]
            assert room.report["incident_brief"]["action"] == "Verify operation authorization"
            audit = capture(room, "audit", pages["policies"], memory)
            assert room.report["incident_brief"]["action"] == "Verify approval provenance"
            assert set(room.report["incident_brief"]["evidence"]) == {current, audit}
            states = {}
            coordinate(room.case, room.samples, operation_states=states)
            assert not any(states.values())
            text = build(room.run_id, room.samples, room.report, 2)
            assert all(value not in text for value in (*previous, *keys))
        finally:
            room.close()
    print("Reopened conflict, case and operation isolation, and fresh audit resolution passed")


if __name__ == "__main__":
    for scenario in ("overlap", "accounts", "elapsed", "separate", "contradiction", "conflict", "unrelated", "missing", "correction"):
        run(scenario)
    replay()
