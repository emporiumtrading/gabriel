"""Paired counterfactual route decisions for a local supervisor queue."""
import json
from secrets import SystemRandom
import sys
from uuid import uuid4

from gabriel.identity.local_investigation import LocalRoom, ROLES


def trial():
    roles = sorted(ROLES)
    full_team = sys.argv[1:] == ["--team"]
    identity = full_team or sys.argv[1:] == ["--identity"]
    checks = identity or sys.argv[1:] == ["--checks"]
    if checks:
        from gabriel.identity.device_inquiries import PATH_FIELDS
        from gabriel.identity.token_review import RESUME_CHECKS
        fields = RESUME_CHECKS if identity else PATH_FIELDS
        if not full_team:
            roles = sorted({entry[0] for entry in fields.values()})
        SystemRandom().shuffle(roles)
    elif len(sys.argv) > 1:
        roles = sys.argv[1:]
        assert sorted(roles) == sorted(ROLES)
    else:
        SystemRandom().shuffle(roles)
    results = []
    for position, left in enumerate(roles[:4] if full_team else roles):
        right = roles[(position + 1) % len(roles)]
        origin = "https://desk.invalid/"
        offered = roles[position:] + roles[:position] if identity else [left, right]
        if full_team:
            SystemRandom().shuffle(offered)
        links = [origin + "docs/view-" + uuid4().hex[:8] for _ in offered]
        choices = [(left, None), (right, None)]
        if checks:
            choices = [(role, code) for code, (role, _, _) in fields.items()
                       if role in offered]
            SystemRandom().shuffle(choices)
        for target, code in choices:
            room = LocalRoom(uuid4())
            try:
                capture = dict(
                    lease=str(uuid4()), evidence=str(uuid4()), digest="a" * 64,
                    when="2026-01-02T00:00:00Z", content="Overview",
                    orientation=dict(
                        source_url=origin + "overview", reported_page_candidates=[],
                        read_only_candidates=links, read_only_candidate_count=len(links),
                        candidate_roles=dict(zip(links, offered)),
                    ), survey=dict(title="Summary", headings=[]),
                )
                pending = offered if checks else [target]
                plan = room.plan(room.case, sorted(ROLES), pending=pending,
                                 comparisons=[code] if checks else [], **capture)
                assert plan["pending"] == pending
                assert plan.get("resume_check") == code
                capture["orientation"]["supervision"] = plan
                ordered = room.record(room.case, **capture)
                assert not room.report["priorities"] and room.report["incident_brief"] is None
                assert set(ordered[1:]) == set(links)
                results.append(dict(options=offered, pending=target,
                                    **(dict(comparison=code, offered_pending=pending) if checks else {}),
                                    lead=plan["lead"], first=offered[links.index(ordered[1])]))
            finally:
                room.close()
    print(json.dumps(results))
    assert all(row["lead"] == row["first"] == row["pending"] for row in results)


if __name__ == "__main__":
    trial()
