"""Paired counterfactual route decisions for a local supervisor queue."""
import json
from secrets import SystemRandom
import sys
from uuid import uuid4

from gabriel.identity.local_investigation import LocalRoom, ROLES


def trial():
    roles = sorted(ROLES)
    if len(sys.argv) > 1:
        roles = sys.argv[1:]
        assert sorted(roles) == sorted(ROLES)
    else:
        SystemRandom().shuffle(roles)
    results = []
    for position, left in enumerate(roles):
        right = roles[(position + 1) % len(roles)]
        origin = "https://desk.invalid/"
        links = [origin + "docs/view-" + uuid4().hex[:8] for _ in range(2)]
        for target in (left, right):
            room = LocalRoom(uuid4())
            try:
                capture = dict(
                    lease=str(uuid4()), evidence=str(uuid4()), digest="a" * 64,
                    when="2026-01-02T00:00:00Z", content="Overview",
                    orientation=dict(
                        source_url=origin + "overview", reported_page_candidates=[],
                        read_only_candidates=links, read_only_candidate_count=2,
                        candidate_roles=dict(zip(links, [left, right])),
                    ), survey=dict(title="Summary", headings=[]),
                )
                plan = room.plan(room.case, sorted(ROLES), pending=[target], **capture)
                assert plan["pending"] == [target]
                capture["orientation"]["supervision"] = plan
                ordered = room.record(room.case, **capture)
                assert not room.report["priorities"] and room.report["incident_brief"] is None
                assert set(ordered[1:]) == set(links)
                results.append(dict(options=[left, right], pending=target,
                                    lead=plan["lead"], first=[left, right][links.index(ordered[1])]))
            finally:
                room.close()
    print(json.dumps(results))
    assert all(row["lead"] == row["first"] == row["pending"] for row in results)


if __name__ == "__main__":
    trial()
