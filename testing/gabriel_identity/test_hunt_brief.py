"""Final recommendations are bound to reconstructed, local evidence."""
from copy import deepcopy
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest

from gabriel.identity.hunt_brief import restore, topics, binding, menu
from gabriel.identity.hunt_reasoning import guidance
from gabriel.identity.hunt_review import validate
from gabriel.identity.hunt_render import closing_summary
from gabriel.identity.service import AccessDenied
from tooling.scripts import gabriel_closing_review as closing
from tooling.scripts.gabriel_hunt_archive import encode_bundle, HuntArchive
from testing.gabriel_browser.closing_exam import stream


def review(monkeypatch, report, votes=("0", "1", "1")):
    calls = []

    def choose(command, **kw):
        calls.append(kw["input"])
        return SimpleNamespace(stdout=votes[len(calls) - 1])

    monkeypatch.setattr(closing.subprocess, "run", choose)
    return closing.close_review("test", report, lambda: None, lambda r: None), calls


@pytest.mark.parametrize(
    "flow,order,expected",
    [
        ("same", True, ["program_with_counter"]),
        ("none", True, ["program_activity"]),
        ("other", True, ["program_activity", "connection_counter"]),
        ("same", False, ["connection_counter"]),
        ("none", False, ["coverage"]),
        ("other", False, ["connection_counter"]),
    ],
)
def test_scope_and_clock(flow, order, expected):
    report = stream(flow, order)
    entries = topics(report)
    assert [kind for kind, _ in entries] == expected
    assert len(menu(entries)) >= 2
    if flow == "other" and order:
        assert entries[0][1][-1] != entries[1][1][0]


def test_independence_minimization_and_floor(monkeypatch):
    report = stream("same", True)
    result, prompts = review(monkeypatch, report, ("1", "0", "0"))
    assert len(prompts) == 3
    assert "chose option" not in prompts[1]
    assert "chose option 1" in prompts[2] and "chose option 0" in prompts[2]
    assert not any(
        x in str(prompts)
        for x in ("8.8.8.8", "unit-", "worker-", "reader-", "local.zip", "Q1")
    )
    report["closing_review"] = result
    report["receipts"][1]["rows"][0]["program"] = "<unsafe>"
    body = closing_summary(report)
    assert "&lt;unsafe&gt;" in body and "<unsafe>" not in body
    assert "still warrants prompt review" in body
    assert "UTC" in body and "KiB+" in body and "8.8.8.8" in body
    assert report["disposition"]["priority"] == "prompt_review"


@pytest.mark.parametrize("bad", ["-1", "2", "true", "1.0", '{"command":"run"}', ""])
def test_invalid_response_cannot_become_a_vote(monkeypatch, bad):
    result, calls = review(monkeypatch, stream("same", True), ("0", bad))
    assert result is None and len(calls) == 2


def test_check_stop_after_first_review(monkeypatch):
    report = stream("none", True)
    calls = []

    def stop():
        if calls:
            raise RuntimeError("stop")

    def choose(*args, **kwargs):
        calls.append(1)
        return SimpleNamespace(stdout="1")

    monkeypatch.setattr(closing.subprocess, "run", choose)
    with pytest.raises(RuntimeError, match="stop"):
        closing.close_review("test", report, stop, lambda r: None)
    assert calls == [1]


def test_archive_and_case_recompute(monkeypatch, tmp_path):
    report = stream("same", True)
    report["closing_review"], _ = review(monkeypatch, report)
    case = dict(id=uuid4(), purpose="performance_test")
    packet = guidance(
        report,
        [
            dict(
                role="incident_scoping",
                status="review",
                opinion=dict(
                    reference="E1",
                    hypothesis="Possibly unusual",
                    alternative="Could be routine",
                    question="Was the operation approved?",
                ),
            )
        ],
        local=True,
    )
    saved = report["closing_review"]["saved"]
    assert set(saved) == {"lead", "challenge", "decision", "binding"}
    archive = HuntArchive(
        tmp_path, uuid4().hex, "https://sample.invalid", b"k" * 32, create=True
    )
    archive.begin("https://sample.invalid", "sha256:" + "1" * 64, ["lineage"])
    for q in report["receipts"]:
        archive.append(q)
    archive.save_focus(packet)
    forged = deepcopy(report)
    forged["closing_review"]["selections"]["decision"]["finding"] = "unsafe"
    with pytest.raises(ValueError):
        archive.finish(forged)
    archive.finish(report)
    assert archive.recover()["terminal"]["closing_v1"] == saved
    for inherited in (0, len(report["receipts"])):
        raw = encode_bundle(
            report["receipts"],
            str(case["id"]),
            case["purpose"],
            uuid4().hex,
            priorities=packet,
            closing=saved,
            inherited=inherited,
        )
        data, body, reconstructed = validate(raw, case)
        assert data["version"] == "aggregate-review-v7"
        assert "Gabriel · closing review" in body
        assert reconstructed["closing_review"] == report["closing_review"]
        for extra in (
            dict(binding="0" * 64),
            dict(lead=True),
            dict(challenge=-1),
            dict(decision=2),
            dict(finding="anything"),
        ):
            with pytest.raises(AccessDenied):
                validate(json.dumps(dict(data, closing=dict(saved, **extra))), case)
    report["receipts"][-1]["digest"] = "0" * 64
    with pytest.raises(ValueError):
        restore(report, saved)


def test_contested_links_stay_visible():
    report = stream("none", True)
    report["comparison_review"] = dict(
        current=[
            dict(
                changes=dict(withdrawn=1),
                revisions=[
                    dict(
                        change="withdrawn",
                        before=["Q2 row 1"],
                        after=["Q2 row 1", "Q2 row 2"],
                        ref="Q3 row 1",
                    )
                ],
            )
        ]
    )
    entries = topics(report)
    assert entries[-1] == ("withdrawn", ["Q2 row 1", "Q2 row 2", "Q3 row 1"])
    proof = dict(binding=binding(report, entries), lead=0, challenge=1, decision=1)
    assert "competing" in restore(report, proof)["selections"]["decision"]["finding"]
    del report["comparison_review"]
    with pytest.raises(ValueError):
        restore(report, proof)


@pytest.mark.parametrize("flow", ["overlap", "reverse"])
@pytest.mark.parametrize("order", [True, False])
def test_competing_program_never_attributes_counter(flow, order):
    from gabriel.identity.hunt_render import render_paths

    report = stream(flow, order)
    decision = report["disposition"]
    assert "shared_counter" in decision["path_kinds"]
    assert "program_with_counter" not in decision["path_kinds"]
    assert decision["priority"] == "investigate"
    index = decision["path_kinds"].index("shared_counter")
    assert set(decision["paths"][index][:2]) == {"Q3 row 1", "Q3 row 2"}
    assert "overlaps multiple connections" in render_paths(decision)
    measurements = closing.measurements(report)
    assert "ordered connections with matching counter evidence: 0" in measurements
    assert "counters shared by competing connections: 1" in measurements


def test_partial_overlap_applies_only_to_affected_counter_rows():
    from gabriel.identity.hunt_followup import flow_result

    target = dict(
        source="Q3 row 1",
        request=dict(evidence=["Q3"], question="Which?"),
        competing=[("Q3 row 2", 10, 11)],
    )
    first = dict(starttime=11, endtime=12, counter="BytesSent", count=1, band="MiB+")
    second = dict(first, starttime=13, endtime=14, counter="bytes_out")
    result = flow_result(target, [first, second], "Q4")
    assert result["conflicts"] == {"Q4 row 1": ["Q3 row 2"]}
    assert len(result["links"]) == 2


@pytest.mark.parametrize("account", ["ordered", "competing", "split"])
@pytest.mark.parametrize("flow", ["same", "none", "other", "reverse"])
def test_mixed_sources_do_not_promote_ambiguous_logins(flow, account):
    report = stream(flow, True, account)
    decision = report["disposition"]
    assert ("account_activity" in decision["path_kinds"]) == (account == "ordered")
    assert (decision["priority"] == "prompt_review") == (flow == "same")
    if account == "ordered":
        index = decision["path_kinds"].index("account_activity")
        assert all(ref.split()[0] != "Q3" for ref in decision["paths"][index])


def test_supervisor_challenges_consensus_deferral(monkeypatch):
    report = stream("none", True)
    result, calls = review(monkeypatch, report, ("1", "1", "1"))
    assert "Challenge both reviewers" in calls[-1]
    assert all("Challenge both reviewers" not in call for call in calls[:-1])
    report["closing_review"] = result
    assert "targeted investigation remains open" in closing_summary(report)


def test_archived_unverified_escalation_is_flagged():
    report = stream("same", False)
    saved = dict(binding=binding(report, topics(report), legacy=True), lead=0, challenge=1, decision=1)
    report["closing_review"] = restore(report, saved)
    assert "do not corroborate this escalation" in closing_summary(report)


def test_unrelated_counter_cannot_offer_escalation(monkeypatch):
    report = stream("other", True)
    result, prompts = review(monkeypatch, report)
    assert all("Escalate promptly" not in p for p in prompts)
    assert result["selections"]["decision"]["priority"] == "investigate"


def test_standalone_counter_replays_old_votes_without_reinterpreting_index():
    report = stream("same", False)
    entries = topics(report)
    assert menu(entries) == [(0, "investigate"), (0, "verify_source")]
    saved = dict(binding=binding(report, entries, legacy=True), lead=1, challenge=0, decision=1)
    assert restore(report, saved)["selections"]["decision"]["priority"] == "prompt_review"
    saved["binding"] = binding(report, entries)
    assert restore(report, saved)["selections"]["decision"]["priority"] == "verify_source"
