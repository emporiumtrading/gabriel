"""Freshly generated, separate-run cases. No stored case records or credentials."""
from copy import deepcopy
import json
from uuid import uuid4

from testing.gabriel_browser.skill_timeline_probe import cat, evaluate, follow, pair, routing
from testing.gabriel_browser.skill_competition_mac import CHECKS


def observations(name):
    old, new = pair(name)
    page = uuid4().bytes
    old.update(page=page, when="2026-11-15T12:15:00Z")
    new.update(page=page, when="2026-11-15T13:15:00Z", tab="two")
    return old, new


def review(case, name, sample):
    roles = evaluate(name, [sample], case)
    return dict(roles=roles, sources=[sample], priorities=[],
                specialist_followups=follow.open_checks([sample], roles))


def packet():
    return dict(options=sorted(routing.ROLES), pending=["recovery_learning"],
                gaps=[], last=[], prior=[], conflict=False)


def controls():
    for name in [*cat.TELEMETRY_SKILLS, *cat.ALERT_SKILLS]:
        case = str(uuid4())
        old, new = observations(name)
        first, fresh = review(case, name, old), review(case, name, new)
        owner = routing.catalog_checks()[name]
        hint = "check_backfill" if name in cat.TELEMETRY_SKILLS else "check_disposition"
        history = follow.CaseQuestions(case)
        history.remember(case, [old], first, {})
        assert not fresh["specialist_followups"]
        before = deepcopy(fresh)
        request, continuing, recalled = follow.rank_checks(packet(), case, new, fresh, history)
        assert not continuing and recalled == {owner: [hint]}
        assert request["role_signals"] == recalled and routing.validated(request)
        assert routing.review_decision(None, request, lambda: False) == (owner, "registered owner")
        assert fresh == before
        for value in (case, old["evidence"], new["evidence"], new["facts"][0]["entity_id"], old["page"].hex()):
            assert value not in json.dumps(request)
        assert not history.match(str(uuid4()), new, fresh, [owner])
        assert not history.match(case, new, fresh, [])
        assert not follow.rank_checks(packet(), case, new, fresh, None)[2]
        assert not follow.rank_checks(dict(packet(), conflict=True), case, new, fresh, history)[2]
        for key in ("skipped", "provisional"):
            assert not history.match(case, dict(new, table_stats={"accepted": 1, key: 1}), fresh, [owner])
        for changed in (dict(new, page=uuid4().bytes), dict(new, when=old["when"]),
                        dict(new, facts=new["facts"]*2)):
            assert not history.match(case, changed, fresh, [owner])
        for field, value in (("entity_id", str(uuid4())), ("event_time", old["facts"][0]["event_time"]),
                             ("event_time", "2026-11-15T14:00:00Z")):
            other = dict(new, facts=[dict(new["facts"][0], **{field: value})])
            assert not history.match(case, other, fresh, [owner])
        changed = deepcopy(new)
        changed["facts"][0]["data"]["authorized"] = "yes"
        assert not history.match(case, changed, fresh, [owner])
        incomplete = deepcopy(fresh)
        incomplete["roles"][owner]["additional_skills"][0]["executed"] = False
        assert not history.match(case, new, incomplete, [owner])
        for recent in ([new], [old, new], []):
            newer = follow.CaseQuestions(case)
            newer.remember(case, recent, fresh, {"one": {old["page"]}})
            newer.remember(case, [old], first, {})
            assert not newer.match(case, new, fresh, [owner])
        repeated = deepcopy(new)
        repeated["facts"][0]["data"] = old["facts"][0]["data"]
        now = review(case, name, repeated)
        request, continuing, recalled = follow.rank_checks(packet(), case, repeated, now, history)
        assert not recalled and not continuing and request["options"] == [owner]
        assert request["check_signals"][name] and routing.validated(request)
    return dict(telemetry=len(cat.TELEMETRY_SKILLS), alerts=len(cat.ALERT_SKILLS))


def all_roles():
    owners = set()
    for names, field, status in CHECKS:
        name = names[0]
        owner = routing.catalog_checks()[name]
        owners.add(owner)
        result = {"status": "review_required"}
        result.update({field: {status: 1}} if field else {status: 1})
        source = dict(evidence=str(uuid4()), tab="one", table_stats={"accepted": 1}, table_kinds={"generated"})
        check = dict(executed=True, name=name, metrics=routing.routing_metrics(result), evidence=[source["evidence"]])
        roles = {owner: dict(additional_skills=[check])}
        report = dict(roles=roles, sources=[source], priorities=[],
                      specialist_followups=follow.open_checks([source], roles))
        original = dict(packet(), pending=sorted(routing.ROLES - {owner}))
        current, _, _ = follow.rank_checks(original, str(uuid4()), source, report)
        assert current["options"] == [owner] and "pending" not in current
        assert routing.validated(current)
        assert routing.review_decision(None, current, lambda: False) == (owner, "registered owner")
        for key in ("timing", "mapping", "token_review", "returns", "question", "transfer"):
            reserved = dict(original, **{key: "reserved"})
            assert follow.rank_checks(reserved, "case", source, report)[0] == reserved
    assert owners == routing.ROLES
    return len(owners)


if __name__ == "__main__":
    print(json.dumps(dict(**controls(), fresh_owners=all_roles())))
