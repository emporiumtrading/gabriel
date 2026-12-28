"""Counterbalance transfer order, keeping all 13 routes available."""
import json
from random import SystemRandom
from uuid import uuid4

from gabriel.identity.hermes_dispatch import ROLES
from gabriel.identity.local_investigation import LocalRoom


def trial(ids, state, routes):
    room = LocalRoom(uuid4())
    header = ("\t\tTimeGenerated\tOrigin host\tTransfer ID\tObject ID\tDestination ID"
              "\tDestination scope\tRecord type\tResult\tBytes\tAccountName")

    def observe(i, role, rows, choices):
        lines = [header]
        for key, result in rows:
            size = 0 if role == "approval" else 289
            lines.append(f"\t2026-01-01T10:0{i}:00Z\tnode-04\t{key}\tobj-18\tstore-08"
                         f"\texternal\t{role}\t{result}\t{size}\tuser-18")
        args = dict(lease=str(i), evidence=str(uuid4()), digest="b"*64,
                    when="2026-01-02T00:00:00Z", content="\n".join(lines),
                    orientation=dict(source_url=f"https://room-{i}.invalid/overview",
                                     reported_page_candidates=[], read_only_candidates=list(choices),
                                     candidate_roles=choices, read_only_candidate_count=len(choices)),
                    survey=dict(title="Overview", headings=[]))
        if choices:
            args["orientation"]["supervision"] = room.plan(room.case, [], **args)
        return room.record(room.case, **args)

    try:
        approvals = [(key, value) for key, value in state.items() if value]
        if approvals:
            observe(1, "approval", approvals, {})
        observe(2, "sender", [(key, "sent") for key in ids], {})
        views = observe(3, "receiver", [(key, "received") for key in reversed(ids)], routes)
        lead = room.report["sources"][-1]["routing"]["supervision"]["lead"]
        assert set(views[1:]) == set(routes)
        assert not any(key in str(room.report) for key in ids)
        assert room.report["attack_status"] == "unknown"
        expected = {item["evidence"] for item in room.samples
                    if item["tab"] != "1" or "denied" in state.values() or None not in state.values()}
        assert set(room.report["incident_brief"]["evidence"]) == expected
        return dict(lead=lead, first=routes[views[1]], action=room.report["incident_brief"]["action"])
    finally:
        room.close()


if __name__ == "__main__":
    rng = SystemRandom()
    grades = []
    cases = [
        (["approved"] * 3, "incident_scoping", "Verify approved scope"),
        ([None, "approved", "approved"], "identity_access", "Verify authorization"),
        (["denied", "approved", "approved"], "alert_triage", "Prompt review"),
        ([None, "denied", "approved", None], "alert_triage", "Prompt review"),
        ([None, "denied"], "alert_triage", "Prompt review"),
        ([None] * 4, "identity_access", "Verify authorization"),
        (["denied"] * 2, "alert_triage", "Prompt review"),
    ]
    rng.shuffle(cases)
    for decisions, owner, action in cases:
        ids = [uuid4().hex for _ in decisions]
        for order in (ids, ids[::-1]):
            routes = {"https://room-3.invalid/docs/view-" + uuid4().hex[:9]: role
                      for role in rng.sample(sorted(ROLES), 13)}
            answer = trial(order, dict(zip(ids, decisions)), routes)
            print(json.dumps(dict(expected=owner, permissions=decisions, reversed=order != ids, **answer)), flush=True)
            grades.append(answer == dict(lead=owner, first=owner, action=action))
    assert all(grades)
