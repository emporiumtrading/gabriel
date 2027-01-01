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


def test_request_requires_same_observation_and_later_check():
    role = "identity_access"
    stage = handoff.PREFIX + role
    receipts = [
        dict(ref=f"Q{i}", stage=stage if i in (1, 3, 4) else "follow_open_alert_triage")
        for i in range(1, 5)
    ]
    sources = {
        "Q1": {role: "Q1 row 1"},
        "Q2": {role: "Q1 row 1", "alert_triage": "Q1 row 3"},
        "Q3": {role: "Q1 row 2"},
        "Q4": {role: "Q1 row 1"},
    }
    turns = [dict(size=1, requests={"incident_scoping": role})]
    assert handoff.waiting_roles(turns, receipts[:3], sources, sources["Q3"]) == []
    assert handoff.waiting_roles(turns, receipts[:3], sources, sources["Q4"]) == [role]
    assert handoff.waiting_roles(turns, receipts, sources, sources["Q4"]) == []
    assert follow.outcomes(receipts, sources, turns)[1, role] == ("Q1 row 1", "Q4")


def test_request_memory_survives_restart_and_never_prompts_with_source_rows(
    monkeypatch,
):
    hunt, packet = setup_turn()
    stage = hunt.choices()[-1]
    role = stage.removeprefix(handoff.PREFIX)
    size = len(hunt.receipts)
    request = dict(size=size, requests={"incident_scoping": role})
    observe(hunt, hunt.choices()[0])
    restored = resume_review(hunt.receipts, [])
    assert restored.check_sources == hunt.check_sources
    sources = follow.sources(restored.ranked_options())
    waiting = handoff.waiting_roles(
        [request], restored.receipts, restored.check_sources, sources
    )
    assert waiting == [role]
    packet.update(
        feedback=last_feedback(restored),
        supervision=restored.choices(),
        comparisons=follow.decision_counts(restored, token),
        sources=sources,
        waiting=waiting,
    )
    calls = []

    def ask(*args, **kwargs):
        calls.append(kwargs["input"])
        return SimpleNamespace(stdout="0")

    monkeypatch.setattr(handoff.subprocess, "run", ask)
    turn = handoff.consult(
        "local",
        packet,
        restored.receipts,
        lambda: None,
        lambda r: None,
        history=[request],
    )

    def choose(options, context, check):
        calls.append(context)
        return restored.choices().index(stage)

    selected = Supervisor.stage(
        SimpleNamespace(choose=choose), packet, lambda: None, handoff=turn
    )
    assert selected == stage
    assert len(calls) == 2
    for prompt in calls:
        assert prompt.count("earlier request still pending") == 1
        assert not any(
            value in prompt
            for value in [*sources.values(), "station-", "viewer", "lab-runner"]
        )

    plan = restored.plan(selected)
    restored.accept(
        [plan["columns"], ["0" if c == plan["marker"] else "" for c in plan["columns"]]]
    )
    report = restored.report()
    report["live_handoffs"] = [
        dict(
            request,
            owner="alert_triage",
            matches=0,
            offered=list(sources),
            selected=role,
        )
    ]
    answer = restored.receipts[-1]["ref"]
    assert f"for {sources[role]} · {answer} returned no rows" in render_findings(report)
    assert not handoff.waiting_roles(
        [request], restored.receipts, restored.check_sources, sources
    )
    assert resume_review(restored.receipts, []).check_sources == restored.check_sources


def test_result_returns_to_requester_only_for_actual_source(monkeypatch):
    from tooling.scripts import gabriel_local_supervisor as local
    import json

    hunt, _ = setup_turn()
    stage, other = hunt.choices()[:2]
    selected = stage.removeprefix(handoff.PREFIX)
    waiting = other.removeprefix(handoff.PREFIX)
    size = len(hunt.receipts)
    observe(hunt, stage)
    report = hunt.report()
    report["live_handoffs"] = [
        dict(
            size=size,
            requests={
                "telemetry_health": selected,
                "recovery_learning": waiting,
            },
        )
    ]
    calls = []

    def reviewer(*args, **kwargs):
        calls.append(kwargs["input"])
        return SimpleNamespace(
            stdout=json.dumps(
                dict(
                    index=0,
                    hypothesis="Possibly an anomaly",
                    alternative="May be scheduled",
                    test="What is the baseline?",
                )
            )
        )

    monkeypatch.setattr(local.subprocess, "run", reviewer)
    (result,) = local.review_returns("device", report, lambda: None, lambda *a: None)
    assert result["review"]["role"] == "telemetry_health"
    assert result["review"]["opinion"]
    answer = hunt.receipts[-1]["ref"]
    source = report["check_sources"][answer][selected]
    assert list(result["sources"].values()) == [[source, answer]]
    assert "Your requested" in calls[0]
    assert not any(
        x in calls[0] for x in [answer, source, "station-", "viewer", "lab-runner"]
    )
    assert "no dedicated check recorded" in render_findings(
        dict(
            report,
            live_handoffs=[
                dict(
                    report["live_handoffs"][0],
                    owner=selected,
                    matches=0,
                    offered=[selected, waiting],
                    selected=selected,
                )
            ],
        )
    )


def test_returning_requester_is_bound_to_last_action_and_original_reviewers(
    monkeypatch,
):
    hunt, packet = setup_turn()
    owner = packet["feedback"]["owner"]
    stage = next(s for s in hunt.choices() if s != handoff.PREFIX + owner)
    selected = stage.removeprefix(handoff.PREFIX)
    turn = dict(
        size=len(hunt.receipts),
        owner=owner,
        matches=packet["feedback"]["matches"],
        requests={owner: selected},
        offered=[s.removeprefix(handoff.PREFIX) for s in hunt.choices()],
        selected=selected,
    )
    observe(hunt, stage)
    returning = follow.requesters(hunt.receipts, hunt.check_sources, [turn])
    assert returning == {owner}
    prompts = []

    def ask(*args, **kwargs):
        prompts.append(kwargs["input"])
        return SimpleNamespace(stdout="0")

    monkeypatch.setattr(handoff.subprocess, "run", ask)
    packet.update(
        feedback=last_feedback(hunt),
        supervision=hunt.choices(),
        returning=sorted(returning),
        sources=follow.sources(hunt.ranked_options()),
        comparisons=follow.decision_counts(hunt, token),
    )
    result = handoff.consult(
        "device", packet, hunt.receipts, lambda: None, lambda r: None
    )
    assert set(result["requests"]) == {selected, owner}
    assert len(prompts) == 2
    assert "your earlier request" not in prompts[0]
    assert "your earlier request" in prompts[1]
    result["selected"] = result["offered"][0]
    observe(hunt)
    report = hunt.report()
    assert handoff.verified(report, [turn, result]) == [turn, result]
    forged = dict(result, requests={selected: None, "recovery_learning": None})
    with pytest.raises(ValueError):
        handoff.verified(report, [turn, forged])
    with pytest.raises(ValueError):
        handoff.verified(report, [result])
    assert not follow.requesters(hunt.receipts, hunt.check_sources, [turn])


def test_workbench_rebuilds_returning_requesters_without_trusting_source_fields():
    from gabriel.identity.hunt_reasoning import guidance
    from gabriel.identity.hunt_session import replay

    h = generated(12, blocked=["lineage"])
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
    previous = last_feedback(h)
    stage = next(s for s in h.choices() if s != handoff.PREFIX + previous["owner"])
    target = stage.removeprefix(handoff.PREFIX)
    turns = [
        dict(
            size=previous["size"], requests=dict.fromkeys(previous["reviewers"], target)
        )
    ]
    observe(h, stage)
    feedback = last_feedback(h)
    assert previous["owner"] not in feedback["reviewers"]
    original = dict.fromkeys(feedback["reviewers"], None)
    extended = {**original, **dict.fromkeys(previous["reviewers"], None)}
    observe(h)

    def reconstruct(votes):
        return replay(
            h.receipts,
            ["lineage"],
            priorities=packet,
            handoffs=[*turns, dict(size=feedback["size"], requests=votes)],
        )

    for votes in (original, extended):
        report = reconstruct(votes)
        assert report["check_sources"] == h.check_sources
        assert report["live_handoffs"][-1]["requests"] == votes
    with pytest.raises(ValueError):
        reconstruct(dict(extended, recovery_learning=None))
    turns[0]["requests"] = dict.fromkeys(previous["reviewers"], None)
    with pytest.raises(ValueError):
        reconstruct(extended)
