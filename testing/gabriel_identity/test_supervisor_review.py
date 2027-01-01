from types import SimpleNamespace
import pytest

from gabriel.identity import device_review as device, supervisor_review as policy
from gabriel.identity.investigation_report import live_returns
from tooling.scripts import gabriel_device_review as worker
from test_device_review import make_return


@pytest.mark.parametrize("votes,finding,prediction,harm,blocked,expected", [
    ([("benign",1)]*2,("benign",1),("benign",.9),False,False,"abstain"),
    ([("benign",0)]*2,("benign",1),("benign",.9),True,False,"escalate"),
    ([("benign",0)]*2,("benign",1),("benign",.9),False,True,"abstain"),
    ([("benign",0)]*2,("benign",1),("benign",.9),False,False,"benign"),
    ([("escalate",1)]*2,("abstain",1),("gap",.7),False,False,"abstain"),
    ([("escalate",0),("abstain",1)],("escalate",1),("gap",.7),False,False,"escalate"),
])
def test_review(votes,finding,prediction,harm,blocked,expected):
    assert policy.reconcile(votes,finding,prediction,harm=harm,blocked=blocked)[0]==expected


@pytest.mark.parametrize("choice", [1,2,3,True,"external"])
def test_native_disagreement(monkeypatch,tmp_path,choice):
    room,path,refs = make_return(monkeypatch,tmp_path)
    packet = device.read(path)
    roles = []
    def select(role,prompt,generate):
        roles.append(role)
        assert policy.LESSON in prompt["task"]
        if len(roles) < 3:
            assert "proposed options" not in prompt["task"]
        return [1,2,1][len(roles)-1],1
    reply = worker.challenge(SimpleNamespace(select=select),packet)
    assert roles[0] != roles[1] and roles[-1]=="supervisor"
    device.publish(path.with_suffix(".advice"), dict(reply,choice=choice))
    report = room.read(room.case,[s["evidence"] for s in room.samples])
    decisions = report["device_reviews"]["decisions"]
    if type(choice) is int and choice in (1,2):
        assert len(decisions)==1 and decisions[0]["evidence"]==refs
        assert any("Gabriel selected" in text and evidence==refs for text,evidence in live_returns(report))
    else:
        assert not decisions and report["device_reviews"]["challenge_unavailable"]==1
    room.close()
    assert not room.challenges.debates


def test_no_third_choice_or_uncited_reply(monkeypatch,tmp_path):
    room,path,_ = make_return(monkeypatch,tmp_path)
    for answers in [[(1,1),(2,1),(3,1)],[(1,1),(2,0)]]:
        with pytest.raises(ValueError):
            worker.challenge(SimpleNamespace(select=lambda *_: answers.pop(0)),device.read(path))
    room.close()


def test_conflicting_sources_override_old_preferences(monkeypatch):
    from gabriel.identity import hermes_dispatch
    from gabriel.identity.local_investigation import LocalRoom
    from test_browser_comparisons import coverage
    from test_device_review import navigation
    from test_local_investigation import record
    from uuid import uuid4
    room = LocalRoom(uuid4())
    record(room,1,coverage("Desk","Missing"))
    record(room,2,coverage("Desk","Available"))
    assert room.report["comparisons"][0]["state"] == "disputed"
    def request(queue, packet, cancelled):
        hermes_dispatch.validated(packet)
        assert packet["conflict"] and packet["pending"][0]=="telemetry_health"
        assert "reviewed_preference" not in packet
        return "telemetry_health"
    monkeypatch.setattr(hermes_dispatch,"request",request)
    plan=room.plan(room.case,[],pending=["identity_access"],
                   **navigation(3,"dashboard",links=["audit","monitoring"]))
    assert plan["lead"]=="telemetry_health" and plan["conflict"]
    room.close()


@pytest.mark.parametrize("withdrawn",[True,False])
def test_preference_is_rechecked_after_model(monkeypatch,withdrawn):
    from gabriel.identity import hermes_dispatch
    from gabriel.identity.local_investigation import LocalRoom
    from test_device_review import navigation
    from uuid import uuid4
    room = LocalRoom(uuid4())
    first = navigation(1,"dashboard",links=["audit","events"])
    monkeypatch.setattr(hermes_dispatch,"request",lambda *_:"identity_access")
    first["orientation"]["supervision"] = room.plan(room.case,[],**first)
    room.record(room.case,**first)
    rows = [(str(uuid4()),"identity_access","recovery_learning") for _ in range(4)]
    consulted = []
    def request(root,packet,cancelled):
        consulted.append(packet.get("reviewed_preference"))
        if withdrawn:
            rows.pop()
        return "recovery_learning"
    monkeypatch.setattr(hermes_dispatch,"request",request)
    view = navigation(2,"dashboard",links=["events","backups"])
    plan = room.plan(room.case,[],lessons=rows[:],refresh_lessons=lambda:rows,**view)
    assert consulted==["recovery_learning"]
    if withdrawn:
        assert "reviewed_preference" not in plan and plan["lead"] is None
    else:
        assert plan["lead"]==plan["reviewed_preference"]=="recovery_learning"
    room.close()


def test_long_source_field_survives_classification():
    from testing.gabriel_browser.calibrated_exam import normalize
    rows = [("The authoritative controller recorded a change to this computer.", "Observed."),
            ("Inventory", "Old configuration")]
    fixed = normalize(rows)
    assert rows[0][0] in fixed[0][1] and rows[0][1] in fixed[0][1]
    assert rows[1] == fixed[1]
    assert fixed == normalize(fixed)


@pytest.mark.parametrize("blocked",["unauthorized", "outside the scope", "pending", "forged", "unexplained"])
def test_prior_cannot_clear_contradicted_approval(blocked):
    from testing.gabriel_browser.calibrated_exam import resolve
    rows = [("Action","Approved service restart"),("Decision",blocked)]
    choice,_ = resolve(rows, [], ("benign",1), [("benign",0),("benign",1)], ("benign",1), False)
    assert choice != "benign"


@pytest.mark.parametrize("prior",["attack","benign","gap"])
def test_confirmed_harm_beats_history_and_consensus(prior):
    from testing.gabriel_browser.calibrated_exam import resolve
    rows = [("Action","Approved test"),("Audit","Confirmed unauthorized disclosure")]
    choice,_ = resolve(rows,[],(prior,.8),[("benign",0),("benign",0)],("benign",0),True)
    assert choice == "escalate"
