"""Feedback between two verified observations, including supervisor disagreement."""
from types import SimpleNamespace
from copy import deepcopy

import pytest

from gabriel.identity.hunt_session import last_feedback, follow, token, resume_review
from gabriel.identity.hunt_render import render_findings
from tooling.scripts import gabriel_handoff as handoff
from tooling.scripts.gabriel_local_supervisor import Supervisor, ROLES
from test_hunt_depth import generated, observe


def setup_turn():
    hunt = generated(9)
    assert last_feedback(hunt) is None
    observe(hunt)
    packet = dict(
        skills=dict.fromkeys(ROLES, 0),
        supervision=hunt.choices(),
        signal=None,
        comparisons=follow.decision_counts(hunt, token),
        feedback=last_feedback(hunt),
    )
    assert len(packet["supervision"]) > 1
    return hunt, packet


def test_supervisor_can_decline_and_replay_checks_actual_successor(monkeypatch):
    hunt, packet = setup_turn()
    calls = []

    def ask(*args, **kw):
        calls.append(kw["input"])
        return SimpleNamespace(stdout="1")

    monkeypatch.setattr(handoff.subprocess, "run", ask)
    turn = handoff.consult("local", packet, hunt.receipts, lambda: None, lambda r: None)
    assert len(calls) == 1

    def choose(options, context, check):
        assert " requests " in context
        calls.append(context)
        return 1

    stage = Supervisor.stage(
        SimpleNamespace(choose=choose), packet, lambda: None, handoff=turn
    )
    assert stage == packet["supervision"][1]
    assert not any(word in str(calls) for word in ("station-", "lab-runner", "viewer"))
    turn["selected"] = stage.removeprefix(handoff.PREFIX)
    assert turn["selected"] not in turn["requests"].values()
    observe(hunt, stage)
    report = resume_review(hunt.receipts, []).report()
    report["live_handoffs"] = handoff.verified(report, [turn])
    assert "completed the next check" in render_findings(report)
    for bad in [
        dict(size=True),
        dict(matches=999),
        dict(requests={}),
        dict(selected=turn["offered"][0]),
        dict(offered=["other"]),
    ]:
        with pytest.raises(ValueError):
            handoff.verified(report, [dict(turn, **bad)])
    with pytest.raises(ValueError):
        handoff.verified(report, [turn, turn])


@pytest.mark.parametrize("answer", ["true", "-1", "999", "1.0", "text", "0"])
def test_no_implicit_request(monkeypatch, answer):
    hunt, packet = setup_turn()
    monkeypatch.setattr(
        handoff.subprocess, "run", lambda *a, **kw: SimpleNamespace(stdout=answer)
    )
    result = handoff.consult(
        "local", packet, hunt.receipts, lambda: None, lambda r: None
    )
    assert list(result["requests"].values()) == [
        None if answer == "0" else "unavailable"
    ]


def test_stop_between_independent_reviewers(monkeypatch):
    hunt, packet = setup_turn()
    event = packet["feedback"]
    event["reviewers"].append("recovery_learning")
    calls = []

    def check():
        if calls:
            raise RuntimeError("stopped")

    def answer(*args, **kwargs):
        calls.append(kwargs["input"])
        return SimpleNamespace(stdout="1")

    monkeypatch.setattr(handoff.subprocess, "run", answer)
    for bad in [
        dict(size=0),
        dict(matches=True),
        dict(owner="unknown"),
        dict(reviewers=["bad"]),
    ]:
        with pytest.raises(ValueError):
            handoff.consult(
                "local",
                dict(packet, feedback=dict(event, **bad)),
                hunt.receipts,
                check,
                lambda r: None,
            )
    invalid = deepcopy(packet)
    invalid["comparisons"][packet["supervision"][0]][2] = "private"
    with pytest.raises(ValueError):
        handoff.consult("local", invalid, hunt.receipts, check, lambda r: None)
    with pytest.raises(RuntimeError, match="stopped"):
        handoff.consult("local", packet, hunt.receipts, check, lambda r: None)
    assert len(calls) == 1


def test_import_reconstructs_options_and_rejects_forged_request():
    import json
    from uuid import uuid4
    from gabriel.identity.hunt_reasoning import guidance
    from gabriel.identity.hunt_review import validate
    from gabriel.identity.service import AccessDenied
    from tooling.scripts.gabriel_hunt_archive import encode_bundle

    case = dict(id=uuid4(), purpose="performance_test")
    h = generated(9, blocked=["lineage"])
    observe(h)
    packet = guidance(
        resume_review(h.receipts, ["lineage"]).report(),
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
    h = resume_review(h.receipts, ["lineage"], priorities=packet)
    observe(h)
    event = last_feedback(h)
    offered = [x.removeprefix(handoff.PREFIX) for x in h.choices()]
    votes = dict.fromkeys(event["reviewers"], offered[-1])
    observe(h)
    for inherited in (0, packet["size"]):
        bundle = encode_bundle(
            h.receipts,
            str(case["id"]),
            case["purpose"],
            uuid4().hex,
            inherited=inherited,
            priorities=packet,
            handoffs=[dict(size=event["size"], requests=votes)],
        )
        data, body, report = validate(bundle, case)
        assert data["version"] == "aggregate-review-v6"
        assert "preferences are advisory" in body
        (turn,) = report["live_handoffs"]
        assert turn["offered"] == offered
        assert turn["selected"] == offered[0]
        assert turn["matches"] == event["matches"]
        assert "matches" not in data["handoffs"][0]
        for bad in [
            {"size": True},
            {"size": len(h.receipts)},
            {"requests": {}},
            {"requests": dict.fromkeys(votes, "recovery_learning")},
            {"matches": 10},
            {"selected": offered[-1]},
        ]:
            modified = dict(data["handoffs"][0], **bad)
            with pytest.raises(AccessDenied):
                validate(json.dumps(dict(data, handoffs=[modified])), case)


def test_deferred_work_survives_resume_until_that_role_checks(monkeypatch):
    hunt, packet = setup_turn()
    roles = [s.removeprefix(handoff.PREFIX) for s in hunt.choices()]
    earlier = dict(size=len(hunt.receipts), requests=dict(alert_triage=roles[-1]))
    history = [earlier]
    prompts = []

    def select(*args, **kwargs):
        prompts.append(kwargs["input"])
        return SimpleNamespace(stdout="0")

    monkeypatch.setattr(handoff.subprocess, "run", select)
    observe(hunt, handoff.PREFIX + roles[0])
    restored = resume_review(hunt.receipts, [])
    packet.update(
        feedback=last_feedback(restored),
        supervision=restored.choices(),
        comparisons=follow.decision_counts(restored, token),
    )
    handoff.consult(
        "local",
        packet,
        restored.receipts,
        lambda: None,
        lambda role: None,
        history=history,
    )
    assert prompts[0].count("previously requested role") == 1
    assert handoff.deferred(history, restored.receipts, roles) == roles[-1:]
    assert not handoff.deferred(history, restored.receipts, roles[:-1])
    observe(restored, handoff.PREFIX + roles[-1])
    assert not handoff.deferred(history, restored.receipts, roles)
