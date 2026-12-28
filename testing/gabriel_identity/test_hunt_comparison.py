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
