"""Offline routing from generated table layouts using the catalog regression corpus."""
import json
from random import SystemRandom
from uuid import uuid4

from gabriel.identity.hermes_dispatch import ROLES
from gabriel.identity.local_investigation import LocalRoom
from testing.gabriel_identity.browser_skill_audit import fixture, row_text, scenarios

rng = SystemRandom()


def exercise(row, peer=None):
    paths = {"https://desk.invalid/docs/view-" + uuid4().hex[:10]: role
             for role in rng.sample(sorted(ROLES), len(ROLES))}
    tables = []
    for fact in row["facts"] + (peer["facts"] if peer else []):
        header, values = row_text(fact).splitlines()
        columns = list(zip(header.strip().split("\t"), values.strip().split("\t"), strict=True))
        rng.shuffle(columns)
        tables.append("\t\t" + "\t".join(c[0] for c in columns) + "\n\t" + "\t".join(c[1] for c in columns))
    room = LocalRoom(uuid4())
    ref = str(uuid4())
    try:
        args = dict(lease="1", evidence=ref, digest="b"*64, when=max(row["as_of"], peer["as_of"] if peer else row["as_of"]),
                    content="\n".join(tables), survey=dict(title="Overview", headings=[]),
                    orientation=dict(source_url="https://desk.invalid/overview", reported_page_candidates=[],
                                     read_only_candidates=list(paths), candidate_roles=paths,
                                     read_only_candidate_count=len(paths)))
        plan = room.plan(room.case, [], **args)
        args["orientation"]["supervision"] = plan
        views = room.record(room.case, **args)
        assert set(views[1:]) == set(paths)
        assert any(check["executed"] and check["name"] == row["skill"] and ref in check["evidence"]
                   for check in room.report["roles"][row["role"]]["additional_skills"])
        expected = sorted([row["role"]] + ([peer["role"]] if peer else []))
        if not peer:
            from gabriel.identity.route_learning import observed_pages
            assert list(observed_pages(room.samples, room.report).values()) == expected, row["role"]
        assert plan.get("check_owners") == expected, (expected, plan)
        return dict(skill=row["skill"], expected=expected, lead=plan["lead"], first=paths[views[1]],
                    basis=plan["check_routing"])
    finally:
        room.close()


def exercises():
    seen = set()
    for row in scenarios():
        if row["role"] in seen or not all(map(row_text, row["facts"])):
            continue
        if row["role"] == "identity_access" and row["skill"] != "identify_dormant_accounts":
            continue
        if len({fact["evidence_id"] for fact in row["facts"]}) != 1:
            continue
        yield row
        seen.add(row["role"])
    assert seen == ROLES


if __name__ == "__main__":
    cases = list(exercises())
    rng.shuffle(cases)
    passed = []
    for row in cases:
        result = exercise(row)
        print(json.dumps(result), flush=True)
        passed.append(result["lead"] == result["first"] == row["role"])
    for row, peer in zip(cases, cases[1:] + cases[:1]):
        result = exercise(row, peer)
        print(json.dumps(dict(result, peer=peer["skill"])), flush=True)
        passed.append(result["lead"] == result["first"] and result["lead"] in result["expected"])
    by_role = {row["role"]: row for row in cases}
    roles = ["alert_triage", "identity_access", "telemetry_health", "detection_engineering", "response_remediation"]
    for left, right in zip(roles, roles[1:] + roles[:1]):
        for active in (left, right):
            pair = [dict(by_role[k], facts=fixture(by_role[k], k != active)["facts"]) for k in (left, right)]
            result = exercise(*pair)
            print(json.dumps(dict(result, issue=active)), flush=True)
            passed.append(result["lead"] == result["first"] == active)
    assert all(passed)
