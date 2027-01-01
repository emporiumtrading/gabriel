from unittest.mock import patch
import pytest

from gabriel.identity import device_review as device
from testing.gabriel_browser import scope_review as review


def fixture():
    sides = {"sender":["s"], "receiver":["r"], "approval":["a"]}
    group = dict(sides=sides, authority="approved", operation_link={"timeline":[1]},
                 state="reported_delivery")
    samples = [dict(tab=str(i), evidence=ref, facts=[],
                    transfers=[dict(role=role, state=state, key="internal-only")])
               for i, (role,ref,state) in enumerate([
                   ("sender","s","sent"), ("receiver","r","received"), ("approval","a","approved")])]
    return dict(deliveries=[group]), samples


@pytest.mark.parametrize("change", ["conflict","wrong_key","withdrawn","shared","same_tab","other_decision"])
def test_withdraw_invalid_binding(change):
    report, samples = fixture()
    group = report["deliveries"][0]
    if change=="conflict":
        group["state"]="disputed"
    elif change=="wrong_key":
        samples[-1]["transfers"][0]["key"]="other"
    elif change=="withdrawn":
        samples.pop()
    elif change=="shared":
        group["positions"]={"s":[1]}
    elif change=="same_tab":
        samples[1]["tab"]=samples[0]["tab"]
    else:
        group["authority"]="denied"
    assert not list(device.transfer_returns(report,samples))


def test_paired_review_requires_response_and_current_citations(tmp_path):
    report,samples=fixture()
    q,=device.transfer_returns(report,samples)
    worker=device.Challenges(tmp_path)
    worker.submit([q],samples)
    assert not list(worker.decisions([q]))
    path,=tmp_path.glob("*.challenge")
    packet=device.read(path)
    assert device.valid_challenge(packet) and "internal-only" not in str(packet)
    assert not device.valid_challenge(dict(packet,signals=["matched transfer authorization denied"]))
    device.publish(path.with_suffix(".advice"),dict(first=0,second=1,choice=1,peer="identity_access"))
    worker.snapshot([q])
    decision,=worker.decisions([q])
    assert decision["evidence"] == ["s","r","a"]
    worker.submit([],samples)
    assert not list(worker.decisions([q]))


@pytest.mark.parametrize("exception,expected",[("", "benign"),(" But extra files were sent.", "abstain"),
                                             (" A job failed.", "abstain")])
def test_negative_boundary_clause(exception,expected):
    rows=[("Audit","The task read files."),("Record","The approved job matches every identifier. No files outside the scope were read."+exception)]
    with patch.object(review.reconciliation_review, "resolve", return_value=("abstain","unverified_scope")):
        args=("threat_hunting",rows,[],("benign",.2),[("benign",1)]*2,("benign",1))
        assert review.resolve(*args,False)[0]==expected
        assert review.resolve(*args,True)[0]=="abstain"


def test_health_needs_successive_responses():
    from testing.gabriel_browser.offline_readiness import stable

    for answers, expected in [([True,False,True],False), ([False,True,True],True)]:
        responses = iter(answers)
        assert stable(None, check=lambda _:next(responses), sleep=lambda _:None, delays=[0]*3) is expected


def test_real_case_pair_and_late_contradiction(tmp_path, monkeypatch):
    from test_operation_chain import scene
    from test_browser_delivery import row
    from test_local_investigation import record
    from gabriel.identity.investigation_report import live_returns

    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(tmp_path))
    room, refs = scene()
    try:
        jobs = [p for p in tmp_path.glob("*.challenge")
                if device.read(p)["checks"] == ["matched_delivery_permission_approved"]]
        path, = jobs
        device.publish(path.with_suffix(".advice"),
                       dict(first=0, second=1, choice=1, peer="identity_access"))
        result = room.read(room.case, set(refs))
        decisions = result["device_reviews"]["decisions"]
        assert any(d["sender"] == "threat_hunting" and d["peer"] == "identity_access"
                   and set(d["evidence"]) == {refs[0],refs[2],refs[-1]} for d in decisions)
        assert any("separate authorization" in text for text, _ in live_returns(result))
        refs.append(record(room, 8, row("approval","denied",0,"0"), page="audit"))
        fresh = room.read(room.case, set(refs))
        assert not any(q.get("transfer_review") for q in fresh["device_reviews"]["followups"])
        assert not any("separate authorization" in text for text, _ in live_returns(fresh))
    finally:
        room.close()


@pytest.mark.parametrize("code,reply,ready", [(12,"",False),(8,"",False),(10,"",False),
                                               (0,"1 1",True),(0,"3 4",False)])
def test_readiness_probe_is_case_free_and_single_attempt(code, reply, ready):
    from testing.gabriel_browser import offline_readiness as health
    from subprocess import CompletedProcess
    with patch.object(health,"assess",return_value=True), patch.object(health.subprocess,"run",
            return_value=CompletedProcess([],code,reply)) as run:
        assert health.probe("reviewer") is ready
        run.assert_called_once()
        assert "Receiver check." in run.call_args.kwargs["input"]


def test_unexpected_failure_is_not_retried():
    from testing.gabriel_browser import offline_readiness as health
    from subprocess import CompletedProcess
    with patch.object(health,"assess",return_value=True), patch.object(health.subprocess,"run",
            return_value=CompletedProcess([],5,"")) as run, pytest.raises(RuntimeError):
        health.stable("reviewer")
    run.assert_called_once()
