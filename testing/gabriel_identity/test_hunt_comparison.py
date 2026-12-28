"""New defensive temporal tests over local synthetic tables."""
import json
from types import SimpleNamespace
from uuid import uuid4
import pytest
from tooling.scripts import gabriel_comparison as local
from gabriel.identity.hunt_comparison import freeze, rebuild
from tooling.scripts.gabriel_hunt_archive import HuntArchive

PLAN = dict(earlier=0, later=1, binding=1, seconds=120)


def tables():
    def row(event, at, device="studio", actor="case-user"):
        return dict(
            eventclass=event,
            actor=actor,
            program="scheduler",
            device=device,
            starttime=at,
            endtime=at,
        )

    return [
        dict(
            stage="window",
            ref="Q1",
            digest="1" * 64,
            at="2026-02-01T12:00:00Z",
            rows=[
                row("authentication", 100),
                row("task", 220),
                row("authentication", 201, "lab"),
                row("authentication", 202, "lab"),
                row("task", 220, "lab"),
                row("task", 310, "new"),
                row("task", 101, actor="unknown"),
                row("task", 100),
                row("task", 221),
                row("task", 4102444799),
                row("authentication", 100),
                row("task", 220),
            ],
        )
    ]


def test_scope_time_replay_and_ambiguity():
    receipts = tables()
    result = local.compare(local.index_rows(receipts), PLAN)
    assert result["matched"] == 1 and result["examples"] == [["Q1 row 1", "Q1 row 2"]]
    assert result["ambiguous"] == 1 and result["unmatched"] == 3
    saved = freeze(receipts, [dict(result, checkpoint=1)])
    assert "case-user" not in json.dumps(saved)
    assert rebuild(receipts + [dict(receipts[0], ref="Q2")], saved) == [
        dict(result, checkpoint=1)
    ]
    with pytest.raises(ValueError):
        rebuild(receipts, saved * 2)
    with pytest.raises(ValueError):
        freeze(receipts, [dict(result, matched=2, checkpoint=1)])
    with pytest.raises(ValueError):
        rebuild([dict(receipts[0], digest="0" * 64)], saved)


@pytest.mark.parametrize(
    "bad",
    [
        dict(earlier=-1),
        dict(later=True),
        dict(later=0),
        dict(later=8),
        dict(binding=2),
        dict(seconds=0),
        dict(seconds=901),
        dict(action="run"),
    ],
)
def test_invalid_plans(bad):
    with pytest.raises(ValueError):
        local.compare(local.index_rows(tables()), dict(PLAN, **bad))


def test_no_external_actions_or_raw_labels(monkeypatch):
    prompts = []

    def answer(command, **kw):
        prompts.append(kw["input"])
        return SimpleNamespace(stdout=json.dumps(PLAN))

    monkeypatch.setattr(local.subprocess, "run", answer)
    first = local.design("offline", tables(), lambda: None)
    assert first["matched"] == 1
    assert local.design("offline", tables(), lambda: None, [first]) is None
    assert "unique predecessors" in prompts[-1]
    assert not any(
        label in str(prompts)
        for label in ("case-user", "scheduler", "studio", "Q1", "2026-02")
    )

    def stop():
        raise RuntimeError("stopped")

    with pytest.raises(RuntimeError):
        local.design("offline", tables(), stop)
    assert len(prompts) == 3


def test_archive_persists_only_validated_comparison_plan(tmp_path):
    receipts = tables()
    result = dict(local.compare(local.index_rows(receipts), PLAN), checkpoint=1)
    args = tmp_path, uuid4().hex, "https://lab.invalid", b"t" * 32
    arc = HuntArchive(*args, create=True)
    arc.begin(args[2], "sha256:" + "0" * 64, [])
    arc.append(receipts[0])
    arc.finish(dict(status="complete", receipts=receipts, local_comparisons=[result]))
    data = HuntArchive(*args, create=False).recover()
    assert rebuild(receipts, data["terminal"]["comparisons_v1"]) == [result]


def test_narrow_window_does_not_hide_second_candidate():
    rows = tables()
    rows[0]["rows"] = rows[0]["rows"][2:5]
    result = local.compare(local.index_rows(rows), dict(PLAN, seconds=18))
    assert result["ambiguous"] == 1 and result["matched"] == 0
    assert not result["examples"]


def test_time_feasibility_does_not_predetermine_label_match():
    receipts = tables()
    earlier, later = receipts[0]["rows"][:2]
    receipts[0]["rows"] = [later, dict(earlier, actor="different")]
    groups = local.index_rows(receipts)
    assert list(groups) == ["authentication", "task"]
    assert local.opportunities(groups, []) == {(0, 1, 0): 120, (0, 1, 1): 120}
    assert local.compare(groups, PLAN)["unmatched"] == 1
    receipts[0]["rows"][1]["device"] = "another"
    assert not local.opportunities(local.index_rows(receipts), [])


def test_rejected_reversed_plan_does_not_become_a_finding(monkeypatch):
    receipts = tables()
    receipts[0]["rows"] = receipts[0]["rows"][:2]
    attempts = []

    def answer(command, **kw):
        attempts.append(kw["input"])
        return SimpleNamespace(stdout=json.dumps(dict(PLAN, earlier=1, later=0)))

    monkeypatch.setattr(local.subprocess, "run", answer)
    assert local.design("offline", receipts, lambda: None) is None
    assert len(attempts) == 2


def test_workbench_rebuilds_comparisons_and_rejects_forged_results():
    from test_hunt_depth import generated, observe
    from gabriel.identity.hunt_session import replay
    from gabriel.identity.hunt_reasoning import guidance
    from gabriel.identity.hunt_review import validate
    from gabriel.identity.service import AccessDenied
    from tooling.scripts.gabriel_hunt_archive import encode_bundle

    h = generated(4, blocked=["lineage"])
    observe(h)
    case = dict(id=uuid4(), purpose="performance_test")
    report = replay(h.receipts, ["lineage"])
    packet = guidance(
        report,
        [
            dict(
                role="incident_scoping",
                status="review",
                opinion=dict(
                    reference="E1",
                    hypothesis="Possibly an anomaly",
                    alternative="May be authorized",
                    question="Check the baseline?",
                ),
            )
        ],
        local=True,
    )
    groups = local.index_rows(h.receipts)
    a, b, field = next(iter(local.opportunities(groups, [])))
    plan = dict(earlier=a, later=b, binding=field, seconds=900)
    result = dict(local.compare(groups, plan), checkpoint=len(h.receipts))
    saved = freeze(h.receipts, [result])
    for inherited in (0, len(h.receipts)):
        bundle = encode_bundle(
            h.receipts,
            str(case["id"]),
            case["purpose"],
            uuid4().hex,
            priorities=packet,
            comparisons=saved,
            inherited=inherited,
        )
        data, body, checked = validate(bundle, case)
        assert data["version"] == "aggregate-review-v5"
        assert "on-device comparisons" in body
        assert checked["local_comparisons"] == [result]
        for bad in (
            dict(saved[0], matched=45),
            dict(saved[0], binding="f" * 64),
            dict(saved[0], plan=dict(plan, seconds=9999)),
            dict(saved[0], checkpoint=0),
        ):
            with pytest.raises(AccessDenied):
                validate(json.dumps(dict(data, comparisons=[bad])), case)


def _activity(kind, moment, actor="client-82", device="desk-477"):
    return dict(
        eventclass=kind,
        starttime=moment,
        endtime=moment,
        device=device,
        actor=actor,
        program="viewer",
    )


def _table(n, *rows):
    return dict(
        ref=f"Q{n}",
        stage="window",
        digest=str(n) * 64,
        at="2026-04-05T13:45:00Z",
        rows=list(rows),
    )


def _history(receipts, bindings=(1, 1)):
    groups = local.index_rows(receipts)
    return [
        dict(
            local.compare(groups, dict(earlier=i, later=i + 1, binding=b, seconds=90)),
            checkpoint=len(receipts),
        )
        for i, b in enumerate(bindings)
    ]


def test_late_conflict_retracts_sequence_and_rebinds_by_name():
    from gabriel.identity.hunt_comparison import reassess, referrals

    first = _table(
        1,
        _activity("authentication", 100),
        _activity("share", 130),
        _activity("task", 150),
    )
    original = _history([first])
    frozen = freeze([first], original)
    early = reassess([first], original)
    assert early["chains"] == [
        dict(
            field="actor",
            stages=["authentication", "share", "task"],
            references=["Q1 row 1", "Q1 row 2", "Q1 row 3"],
        )
    ]
    second = _table(
        2, _activity("dns", 1), _activity("authentication", 10), _activity("share", 130)
    )
    receipts = [first, second]
    review = reassess(receipts, rebuild(receipts, frozen))
    assert review["chain_count"] == 0 and not review["chains"]
    result = review["current"][0]
    assert result["changes"]["withdrawn"] == 1
    assert result["revisions"] == [
        dict(
            change="withdrawn",
            ref="Q1 row 2",
            before=["Q1 row 1"],
            after=["Q2 row 2", "Q1 row 1"],
        )
    ]
    assert not result["examples"] and original[0]["matched"] == 1
    assert set(referrals(review)) == {"identity_access", "incident_scoping"}
    assert "client-82" not in json.dumps(review)
    assert "former matches now ambiguous" in local.summary(result)
    with pytest.raises(ValueError):
        reassess(receipts, [dict(original[0], matched=9)])


def test_reassessment_counts_all_rows_and_distinguishes_new_from_changed():
    from gabriel.identity.hunt_comparison import reassess

    seed = _table(
        1,
        _activity("file", 101, "actor-a"),
        *[_activity("network", 120, f"actor-{i}") for i in range(9)],
    )
    earlier = _history([seed], (1,))
    later = _table(
        2,
        *[_activity("file", 108, f"actor-{i}") for i in range(9)],
        _activity("file", 109, "actor-2"),
        _activity("network", 124, "actor-b"),
    )
    result = reassess([seed, later], earlier)["current"][0]
    assert result["changes"] == dict(added=1, resolved=8, contested=1, withdrawn=0)
    assert len(result["examples"]) == len(result["revisions"]) == 5
    assert (
        result["matched"] == 8 and result["ambiguous"] == 1 and result["unmatched"] == 1
    )


def test_sequence_requires_exact_middle_and_matching_binding():
    from gabriel.identity.hunt_comparison import reassess

    rows = [
        _table(
            1, _activity("file", 100), _activity("task", 155), _activity("network", 201)
        )
    ]
    assert not reassess(rows, _history(rows, (0, 1)))["chains"]
    rows[0]["rows"].insert(2, _activity("task", 200))
    assert not reassess(rows, _history(rows))["chains"]
    rows[0]["rows"][2]["actor"] = "other"
    rows[0]["rows"][3]["actor"] = "other"
    assert not reassess(rows, _history(rows))["chains"]


def test_reassessment_privacy_and_independent_role_review(monkeypatch):
    from gabriel.identity.hunt_comparison import reassess
    from tooling.scripts import gabriel_local_supervisor as supervisor

    seed = _table(1, _activity("file", 110), _activity("network", 140))
    after = _table(2, _activity("file", 105))
    review = reassess([seed, after], _history([seed], (0,)))

    def capture(model, role, question, challenge, facts, indexes, prior, check):
        assert facts == [
            "An earlier link now has competing predecessors. Recheck attribution."
        ]
        assert prior is None
        return dict(role=role)

    monkeypatch.setattr(supervisor, "_review", capture)
    result = supervisor.review_returns(
        "local",
        dict(comparison_review=review, challenges=[], focus_history=[]),
        lambda: None,
        lambda *args: None,
    )
    assert {x["review"]["role"] for x in result} == {
        "threat_hunting",
        "incident_scoping",
    }
    assert "Q2 row 1" in json.dumps(result)


@pytest.mark.parametrize("choice", [0, 1, -1, 4, True, {}, "1"])
def test_select_complete_relationship_on_invalid_tuple(monkeypatch, choice):
    receipts = tables()
    receipts[0]["rows"] = receipts[0]["rows"][:2]
    replies = iter([dict(PLAN, seconds=1), choice])

    def respond(*args, **kwargs):
        return SimpleNamespace(stdout=json.dumps(next(replies)))

    monkeypatch.setattr(local.subprocess, "run", respond)
    result = local.design("offline", receipts, lambda: None)
    if type(choice) is int and choice in (0, 1):
        assert result["seconds"] == (120, 900)[choice]
        assert result["matched"] == 1
    else:
        assert result is None


def test_model_failure_is_not_a_choice(monkeypatch):
    calls = []

    def refuse(*args, **kwargs):
        calls.append(1)
        raise local.subprocess.CalledProcessError(3, "offline")

    monkeypatch.setattr(local.subprocess, "run", refuse)
    assert local.design("offline", tables(), lambda: None) is None
    assert calls == [1]


def test_review_preserves_contradictions_after_many_resolutions():
    from gabriel.identity.hunt_comparison import reassess

    receipts = tables()
    start, end = receipts[0]["rows"][:2]
    subjects = [f"lab-{i}" for i in range(8)]
    receipts[0]["rows"] = [start] + [dict(end, device=d) for d in subjects] + [end]
    original = local.compare(local.index_rows(receipts), PLAN)
    additions = [dict(start, device=d) for d in subjects]
    additions.append(dict(start, starttime=101, endtime=101))
    receipts.append(dict(receipts[0], ref="Q2", rows=additions))
    row = reassess(receipts, [dict(original, checkpoint=1)])["current"][0]
    assert row["changes"]["resolved"] == 8
    assert row["changes"]["withdrawn"] == 1
    assert len(row["revisions"]) == 5
    assert row["revisions"][0]["change"] == "withdrawn"
