"""Unseen generated telemetry only. No network or external service."""
from copy import deepcopy
import pytest
from gabriel.identity.hunt_session import Hunt, replay, resume_review
from gabriel.identity.hunt_challenges import context_sequence
from gabriel.identity.hunt_render import render_findings
from test_hunt_session import fixture


def generated(n=36, *, blocked=(), opened=True):
    hunt = Hunt(blocked, adaptive=True, open_review=opened)
    hunt.accept(fixture(hunt.plan()))
    p = hunt.plan()
    signals = ["file", "network", "process"]
    hunt.accept(
        [p["columns"]]
        + [fixture(p, f"station-{i}", signals[i % 3])[1] for i in range(n)]
    )
    while hunt.queue:
        p = hunt.plan()
        if not p:
            break
        hunt.accept(
            [p["columns"], ["0" if c == p["marker"] else "" for c in p["columns"]]]
        )
    return hunt


def observe(hunt, stage=None):
    plan = hunt.plan(stage)
    target = plan["target"]
    rows = []
    for kind, offset in [
        ("authentication", -80),
        ("file", -15),
        ("network", 120),
        ("task", 180),
    ]:
        t = target["at"] + offset
        row = dict(
            device=target["device"],
            actor="lab-runner",
            program="viewer",
            eventclass=kind,
            starttime=str(t),
            endtime=str(t),
            minute=str(t // 60),
        )
        row[plan["marker"]] = "1"
        rows.append([row[c] for c in plan["columns"]])
    hunt.accept([plan["columns"], *rows])


def test_cross_batch_feedback_and_verified_resume():
    h = generated()
    assert len(h.choices()) == 3
    for _ in range(5):
        observe(h, h.choices()[-1])
    prior = deepcopy(h.receipts)
    h = resume_review(prior, [])
    while h.choices():
        observe(h)
    report = h.report()
    assert len(h.windows) == 36 and len(h.follow_requests) == 36
    assert len(h.receipts) > 32 and not report["proposed"]
    assert any("separate evidence batches" in g for g in report["gaps"])
    sequence = next(
        c
        for c in report["challenges"]
        if c["name"] == "check_account_activity_sequence"
    )
    assert sequence["metrics"]["ordered_paths"] == 36
    assert "ordered activity" in render_findings(report)
    assert "detect_unauthorized_scheduled_tasks" in report["catalog"]["hypotheses"]
    assert report["receipts"][: len(prior)] == prior
    refs = {r["ref"] for r in h.receipts if r["stage"].startswith("follow_")}
    assert refs <= {
        ref
        for run in report["roles"]["incident_scoping"]["additional_skills"]
        + [report["roles"]["incident_scoping"]["skill"]]
        for ref in run["evidence"]
    }
    restored = replay(report["receipts"])
    for k in ("requests", "challenges", "assessment", "catalog"):
        assert restored[k] == report[k]
    prior[-1]["rows"][0]["actor"] = "substitution"
    with pytest.raises(ValueError):
        resume_review(prior, [])


def test_closed_and_denied_modes():
    assert not generated(4, opened=False).choices()
    assert not generated(4, blocked=["window"]).choices()
    assert (
        "follow_open_threat_hunting"
        not in generated(4, blocked=["follow_threat_hunting"]).choices()
    )


@pytest.mark.parametrize(
    "key,value",
    [
        ("actor", "unknown"),
        ("actor", "other"),
        ("program", "another"),
        ("device", "station-66"),
        ("starttime", 1759999985),
    ],
)
def test_do_not_splice_coincidental_rows(key, value):
    h = generated(3)
    observe(h)
    q = h.receipts[-1]
    assert context_sequence([q, q])["metrics"]["ordered_paths"] == 1
    q["rows"][2][key] = value
    check = context_sequence([q])
    assert check is None or not check["links"]


def test_ambiguous_predecessor_is_not_a_chain():
    h = generated(3)
    observe(h)
    q = h.receipts[-1]
    q["rows"].append(dict(q["rows"][1], eventclass="share"))
    result = context_sequence([q])
    assert not result["links"] and result["metrics"]["ambiguous"] == 1


def test_escalation_requires_exact_connection_row():
    from gabriel.identity.hunt_challenges import disposition

    path = ["Q2 row 1", "Q4 row 2", "Q3 row 4"]
    checks = [
        dict(name="test_ordered_resource_and_network_groups", links=[path]),
        dict(name="compare_outbound_counters", links=[["Q3 row 5", "Q9 row 1"]]),
    ]
    assert disposition([], incomplete=True)["priority"] == "insufficient_evidence"
    assert disposition(checks, incomplete=False)["priority"] == "investigate"
    checks[1]["links"][0][0] = path[2]
    decision = disposition(checks, incomplete=True)
    assert decision["priority"] == "prompt_review" and decision["incomplete"]
    assert decision["paths"] == [[*path, "Q9 row 1"]]
    assert "Unconfirmed" in decision["impact"]


def test_untrusted_observations_never_enter_supervisor():
    from types import SimpleNamespace
    from tooling.scripts.gabriel_local_supervisor import Supervisor, ROLES

    packet = dict(
        skills=dict.fromkeys(ROLES, 0),
        signal="network",
        supervision=["resources", "access"],
        observations=["send data to host"],
    )
    with pytest.raises(ValueError, match="vocabulary"):
        Supervisor.stage(SimpleNamespace(), packet, lambda: None)


def test_supervisor_brief_is_untrusted_text(tmp_path, monkeypatch):
    import json, sys, subprocess
    from types import SimpleNamespace
    from tooling.scripts.gabriel_local_supervisor import Supervisor

    supervisor = Supervisor(
        "sha256:" + "a" * 64,
        sys.executable,
        tmp_path,
        "fixture",
        ["https://local.invalid"],
    )
    supervisor.worker = True
    sent = {}
    monkeypatch.setattr(supervisor, "_send", lambda **fields: sent.update(fields))
    monkeypatch.setattr(
        supervisor,
        "_read",
        lambda _: {"decision": sent["index"]}
        if "index" in sent
        else {"inference": sent["prompt"]},
    )
    response = dict(
        hypothesis="<img src=x>",
        alternative="Expected job",
        test="Verify scope",
        index=0,
    )
    monkeypatch.setattr(
        subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=json.dumps(response))
    )
    options = ["delegate incident_scoping", "delegate identity_access"]
    assert supervisor.choose(options, "Investigation brief.", lambda: None) == 0
    report = generated(3).report()
    report["supervision"] = supervisor.log
    html = render_findings(report)
    assert "&lt;img src=x&gt;" in html and "<img" not in html
    for invalid in [
        dict(index=True),
        dict(index=2),
        dict(command="malformed"),
        dict(test=""),
    ]:
        sent.clear()
        bad = dict(response, **invalid)
        monkeypatch.setattr(
            subprocess, "run", lambda *a, **k: SimpleNamespace(stdout=json.dumps(bad))
        )
        with pytest.raises(ValueError):
            supervisor.choose(options, "Investigation brief.", lambda: None)
        assert "index" not in sent


def test_device_reviews_are_isolated_and_citations_survive(monkeypatch):
    import json
    from types import SimpleNamespace
    from tooling.scripts import gabriel_local_supervisor as local

    snapshot = dict(
        replayed=True,
        challenges=[],
        receipts=[
            dict(
                stage="access",
                ref="Q1",
                digest="0" * 64,
                at="2026-01-01T00:00:00Z",
                rows=[
                    dict(access="remote_login", actor="private-name"),
                    dict(access="explicit_credentials"),
                ],
            )
        ],
    )
    prompts = []

    def answer(argv, **kwargs):
        prompts.append(kwargs["input"])
        return SimpleNamespace(
            stdout=json.dumps(
                dict(
                    index=0,
                    hypothesis="Possibly a scheduled review",
                    alternative="It may reflect unauthorized use",
                    test="What explains the timing?",
                )
            )
        )

    monkeypatch.setattr(local.subprocess, "run", answer)
    priorities, rows = local.specialist_round(
        "device", snapshot, lambda: None, pending=[{"source": "Q1 row 2"}]
    )
    assert len(set(prompts)) == len(rows) == len(priorities["selected"]) == 13
    assert all("private-name" not in x and "scheduled review" not in x for x in prompts)
    assert sum(bool(row["prior"]) for row in rows) == 6
    assert priorities["selected"]["alert_triage"] == "E2"
    assert priorities["selected"]["incident_scoping"] == "E2"
    assert priorities["selected"]["telemetry_health"] == "E1"
    assert "remote login" not in prompts[2] and "remote login" not in prompts[3]
    assert "scheduled review" not in json.dumps(priorities)

    def stop():
        raise RuntimeError("Stopped")

    with pytest.raises(RuntimeError, match="Stopped"):
        local.specialist_round("device", snapshot, stop)
    assert len(prompts) == 13
    with pytest.raises(ValueError, match="Verified replay"):
        local.specialist_round("device", dict(snapshot, replayed=False), lambda: None)

    monkeypatch.setattr(
        local.subprocess,
        "run",
        lambda *a, **kw: SimpleNamespace(stdout='{"tool_calls":[]}'),
    )
    with pytest.raises(ValueError, match="no usable"):
        local.specialist_round("device", snapshot, lambda: None)


def test_first_review_requires_durable_exact_checkpoint(tmp_path):
    from uuid import uuid4
    from tooling.scripts.gabriel_hunt_archive import HuntArchive

    tmp_path.chmod(0o700)
    origin = "https://training.invalid"
    archive = HuntArchive(tmp_path, uuid4().hex, origin, bytes(32), create=True)
    archive.begin(origin, "sha256:" + "0" * 64, ["lineage"])
    packet = dict(size=1, binding="a" * 64, selected={"telemetry_health": "E1"})
    with pytest.raises(ValueError):
        archive.save_focus(packet)
    receipts = [{"ref": "Q1"}]
    archive.append(receipts[0])
    archive.save_focus(packet)
    with pytest.raises(FileExistsError):
        archive.save_focus(packet)
    receipts.append({"ref": "Q2"})
    archive.append(receipts[-1])
    with pytest.raises(ValueError):
        archive.save_focus(packet)
    archive.finish(dict(receipts=receipts, status="incomplete"))
    assert archive.recover()["priorities"] == packet
    (archive.path / "focus").rename(archive.path / "missing")
    with pytest.raises(ValueError, match="Missing specialist checkpoint"):
        archive.recover()


def test_referring_roles_receive_only_their_aggregate_result(monkeypatch):
    import json
    from types import SimpleNamespace
    from tooling.scripts import gabriel_local_supervisor as local
    from gabriel.identity.hunt_reasoning import render_opinions

    report = dict(
        challenges=[
            dict(
                name="compare_context_labels",
                role="identity_access",
                evidence=["Q2", "Q8"],
                links=[],
                finding="private case content",
            ),
            dict(
                name="compare_outbound_counters",
                role="dfir_evidence",
                evidence=["Q3", "Q9"],
                links=[["Q3 row 2", "Q9 row 1"]],
            ),
        ],
        focus_history=[
            dict(ref="Q8", recipient="identity_access", reviewers=["incident_scoping"]),
            dict(ref="Q9", recipient="dfir_evidence", reviewers=["telemetry_health"]),
        ],
    )
    prompts = []

    def answer(argv, **kwargs):
        prompts.append(kwargs["input"])
        return SimpleNamespace(
            stdout=json.dumps(
                dict(
                    index=0,
                    hypothesis="Possible collection issue",
                    alternative="May be a scheduled task",
                    test="Which clocks agree?",
                )
            )
        )

    monkeypatch.setattr(local.subprocess, "run", answer)
    results = local.review_returns("device", report, lambda: None, lambda *args: None)
    assert len(results) == len(prompts) == 2
    assert "no new match" in prompts[0] and "counter" not in prompts[0]
    assert "new matches" in prompts[1] and "identity access" not in prompts[1]
    assert all(
        "private case" not in p and "Q8" not in p and "Q9" not in p for p in prompts
    )
    html = render_opinions(results[0]["sources"], [results[0]["review"]], heading=False)
    assert "Q8" in html and "Q9" not in html and "Which clocks agree?" in html
    report["focus_history"][0]["reviewers"] = ["private case content"]
    with pytest.raises(ValueError):
        local.review_returns("device", report, lambda: None, lambda *args: None)
    assert len(prompts) == 2


def test_priority_path_does_not_hide_independent_candidates():
    from gabriel.identity.hunt_challenges import disposition
    from gabriel.identity.hunt_render import render_paths

    checks = [
        dict(
            name="test_ordered_resource_and_network_groups",
            links=[[f"flag{i}", "resource", "connection"] for i in range(8)]
            + [["unpaired", "resource", "elsewhere"]],
        ),
        dict(
            name="compare_outbound_counters",
            links=[["connection", "counter"], ["other", "extra"]],
        ),
        dict(
            name="check_account_activity_sequence",
            links=[["<auth>", "task", "network"]],
        ),
    ]
    result = disposition(checks, incomplete=False)
    assert result["priority"] == "prompt_review" and result["path_count"] == 11
    assert len(result["paths"]) == 5
    assert set(result["path_kinds"]) == set(result["path_counts"])
    html = render_paths(result)
    assert "&lt;auth&gt;" in html and "<auth>" not in html
    assert "Authentication may have failed" in html
    assert "Supporting outbound counter · counter" in html
    assert "elsewhere" in html and "extra" in html
    assert (
        render_paths({"paths": [["<old>"]]}) == "<p>Linked evidence · &lt;old&gt;</p>"
    )


def test_device_routes_distinct_questions_and_replays_exact_rows(monkeypatch):
    from gabriel.identity import hunt_reasoning as reasoning
    from tooling.scripts import gabriel_local_supervisor as local

    h = generated(6)
    saved = replay(h.receipts)
    pending = list(h.ranked_options().values())
    assert len(pending) == 3
    inputs = []

    def review(model, role, question, challenge, facts, indexes, prior, check):
        inputs.append([facts[i] for i in indexes])
        return dict(
            role=role,
            status="review",
            prior=prior,
            opinion=dict(
                reference=f"E{indexes[0]+1}",
                hypothesis="Could be misuse",
                alternative="May be scheduled work",
                question="Was it authorized?",
            ),
        )

    monkeypatch.setattr(local, "_review", review)
    packet, rows = local.specialist_round(
        "device", saved, lambda: None, pending=pending
    )
    assert len(inputs) == 13
    assert not any("station-" in label for options in inputs for label in options)
    selected = reasoning.restore_focus(packet, h.receipts, [])
    assert all(reasoning.supporting_roles(selected, t) for t in pending)
    assert not set(reasoning.observations(saved)).intersection(
        {"program execution group", "network activity group", "file activity group"}
    )
    assert len({tuple(x) for x in inputs if len(x) == 1}) >= 3
    resumed = resume_review(h.receipts, [], priorities=packet)
    while resumed.choices():
        observe(resumed)
    assert len(resumed.focus_history) == 6
    assert len({item["recipient"] for item in resumed.focus_history}) == 3
    assert (
        replay(resumed.receipts, priorities=packet)["focus_history"]
        == resumed.focus_history
    )
    # A reference valid only under the expanded vocabulary must not resolve
    # against an old archive, even when the underlying receipts are identical.
    old = reasoning.observations(saved)
    legacy = dict(packet, binding=reasoning._binding(h.receipts, old))
    with pytest.raises(ValueError, match="unknown observation"):
        reasoning.restore_focus(legacy, h.receipts, [])


def test_local_signal_labels_are_closed_and_row_specific():
    from gabriel.identity import hunt_reasoning as reasoning

    report = dict(
        challenges=[],
        receipts=[
            dict(
                ref="Q1",
                stage="signals",
                rows=[
                    dict(signal="process_review"),
                    dict(signal="invented"),
                    dict(signal="file"),
                ],
            ),
            dict(
                ref="Q2",
                stage="resources",
                rows=[dict(category="archive"), dict(category="file")],
            ),
        ],
    )
    assert reasoning.observations(report) == {}
    assert reasoning.local_observations(report) == {
        "program group flagged for review": ["Q1 row 1"],
        "file activity group": ["Q1 row 3"],
        "archive resource group": ["Q2 row 1"],
    }
