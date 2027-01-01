"""Generated examples only. No browser, network or provider access."""
from uuid import uuid4

import pytest
from gabriel.identity import adaptive_skills as skills
from gabriel.identity.local_investigation import LocalRoom
from testing.gabriel_identity.test_local_investigation import record


def pair(**changes):
    common = dict(device="unit-01", program="sample", starttime=1, endtime=10)
    later = dict(common, starttime=910, endtime=910)
    later.update(changes)
    return [
        dict(stage="resources", ref="A", rows=[dict(common, category="archive")]),
        dict(stage="connections", ref="B", rows=[later]),
    ]


def test_review_and_apply_excludes_known_links():
    (result,) = skills.hunt_rules(pair(), [])
    assert result["links"] == [["A row 1", "B row 1"]]
    assert result["status"] == "applied_locally" and result["fixtures"] == 9
    assert not result["external_actions"] and not result["quality_qualified"]
    assert skills.hunt_rules(pair(), [dict(links=result["links"])]) == []
    assert skills.hunt_rules(pair(), []) == [result]


@pytest.mark.parametrize(
    "change",
    [
        dict(device="other"),
        dict(program="unknown"),
        dict(starttime=10),
        dict(starttime=911, endtime=911),
        dict(starttime=22, endtime=19),
        dict(device=""),
    ],
)
def test_unsupported_link(change):
    assert not skills.hunt_rules(pair(**change), [])


@pytest.mark.parametrize(
    "change",
    [
        dict(seconds=901),
        dict(operation="execute"),
        dict(command="write"),
        dict(owner="other"),
        dict(reviewer="dfir_evidence"),
        dict(version=True),
        dict(right="other"),
    ],
)
def test_review_rejects_mutations(change):
    rule = skills.compile_rule("archive", "network", "device_program")
    assert not skills.review(dict(rule, **change))


def test_wrong_matcher_cannot_pass_review(monkeypatch):
    monkeypatch.setattr(skills, "evaluate", lambda rule, rows: [tuple(rows)])
    assert not skills.hunt_rules(pair(), [])


def test_local_cross_view_check():
    room = LocalRoom(uuid4())
    one = record(
        room,
        1,
        "\t\tHost\tCloud finding\tState\tAuthorized\n\tbeta-42\tPolicy drift\tPresent\tNo",
    )
    two = record(
        room, 2, "\t\tHost\tResponse check\tPassed\n\tbeta-42\tDependencies\tNo"
    )
    report = room.read(room.case, [one, two])
    assert report["catalog"]["registered"] == 260
    assert 0 < report["catalog"]["executed"] < 260
    (result,) = report["adaptive_skills"]
    assert result["links"] == [[one, two]]
    assert "Applied locally" in skills.render(report)
    assert not skills.browser_rules(
        [room.samples[0], dict(room.samples[1], tab=room.samples[0]["tab"])]
    )


def test_verified_prefix_reuses_check_and_retests_before_new_evidence(monkeypatch):
    old = pair()
    (first,) = skills.hunt_rules(old, [])
    later = dict(pair(starttime=50, endtime=60)[1], ref="C")
    receipts = old + [later]
    (run,) = skills.hunt_rules(receipts, [], 2)
    assert run["rule_id"] == first["rule_id"]
    assert run["rebuilt_from_prior_evidence"] and run["new_matches"] == 1
    assert run["match_count"] == 2
    assert not skills.hunt_rules(receipts, [], 1)[0]["rebuilt_from_prior_evidence"]
    check = skills.review
    passed = set()

    def reject_reuse(rule):
        key = str(rule)
        if key in passed:
            return False
        passed.add(key)
        return check(rule)

    monkeypatch.setattr(skills, "review", reject_reuse)
    assert not skills.hunt_rules(receipts, [], 2)
