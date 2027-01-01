from concurrent.futures import ThreadPoolExecutor
import time
import pytest
from testing.gabriel_browser import steady_exam as steady


def test_serial_sessions_do_not_replay_or_change_missing_decision(monkeypatch):
    active, calls = [], []
    def native(answer):
        assert not active
        active.append(1)
        calls.append(answer)
        time.sleep(.02)
        active.pop()
        return answer
    monkeypatch.setattr(steady.classroom, "infer", native)
    stats = dict(requests=0, no_response=0)
    expected = [(1, 0), (None, None), (2, 1)]
    with steady.single_flight(stats), ThreadPoolExecutor(3) as pool:
        assert list(pool.map(steady.classroom.infer, expected)) == expected
    assert len(calls) == 3
    assert stats == dict(requests=3, no_response=1)
    assert steady.classroom.infer is native


def test_backoff_recovers_without_case_input():
    delays = []
    checks = iter([False, False, True])
    assert steady.wait_ready("reviewer", lambda _:next(checks), delays.append)
    assert delays == [10,30]
    assert not steady.wait_ready("reviewer", lambda _:False, delays.append)


def test_exceptions_restore_transport():
    old = steady.classroom.infer
    with pytest.raises(RuntimeError), steady.single_flight({}):
        raise RuntimeError()
    assert steady.classroom.infer is old


@pytest.mark.parametrize("code", [2,3,4,5,6,7,9,11])
def test_nontransient_generation_errors_are_final(monkeypatch, code):
    import subprocess
    calls = []
    def fail(cmd, **kw):
        calls.append(cmd)
        raise subprocess.CalledProcessError(code, cmd)
    monkeypatch.setattr(steady.classroom.subprocess, "run", fail)
    assert steady.classroom.infer("local", "review", [("1","a"),("2","b")], [], list("abcd")) == (None,None)
    assert len(calls) == 1


@pytest.mark.parametrize("code", [8,10,12])
def test_transient_service_failure_waits_and_recovers(monkeypatch, code):
    import subprocess
    sleeps = []
    calls = []
    def run(cmd, **kw):
        calls.append(cmd)
        if len(calls)==1:
            raise subprocess.CalledProcessError(code, cmd)
        return subprocess.CompletedProcess(cmd,0,"2 1")
    monkeypatch.setattr(steady.classroom.subprocess,"run",run)
    monkeypatch.setattr(steady.classroom.time,"sleep",sleeps.append)
    assert steady.classroom.infer("local","review",[("1","a"),("2","b")],[],list("abcd")) == (2,1)
    assert len(calls)==(2 if code==8 else 3) and sleeps==[1 if code == 8 else 10]


def test_new_candidate_training_and_validation_are_disjoint():
    from testing.gabriel_browser.recovery_training import checked_pair, practice
    from testing.gabriel_browser.blind_series import normalized
    training = list(practice())
    assert len(training)==1353
    assert max(x[0] for x in training)==32
    signatures = {normalized(dict(observations=r)) for _,r,*_ in training}
    validation = list(checked_pair(33))
    assert len(validation)==76
    assert all(normalized(dict(observations=r)) not in signatures for _,r,*_ in validation)


@pytest.mark.parametrize("reply,wanted", [((0,1),"urgent_inconclusive"), ((1,1),"urgent_inconclusive"),
                                          ((2,0),"urgent_inconclusive"), ((2,1),"escalate"),
                                          ((3,1),"urgent_inconclusive"), ((None,None),None)])
def test_triage_requires_matching_citation(reply,wanted):
    from testing.gabriel_browser.semantic_review import triage_impact
    calls = iter([(0,1),reply])
    assert triage_impact(lambda *_:next(calls), None, "incident_scoping",
                         [("a","Page"),("b","Reported impact")], [], "benign") == wanted


def test_health_probes_never_receive_case_data(monkeypatch):
    import subprocess
    sleeps, calls = [], []
    def run(cmd, **kw):
        calls.append(kw["input"])
        if len(calls) <= 3:
            raise subprocess.CalledProcessError(12, cmd)
        return subprocess.CompletedProcess(cmd,0,"1 0")
    monkeypatch.setattr(steady.classroom.subprocess,"run",run)
    monkeypatch.setattr(steady.classroom.time,"sleep",sleeps.append)
    args = ("local","case-token",[("1","private-A"),("2","private-B")],["private-C"],list("abcd"))
    assert steady.classroom.infer(*args) == (1,0)
    assert sleeps == [10,30,60]
    assert len(calls)==5 and calls[0]==calls[-1]
    assert all("private-" not in line and "case-token" not in line for line in calls[1:-1])


@pytest.mark.parametrize("code,attempts", [(12,5),(10,5),(5,2),(3,2)])
def test_unhealthy_service_never_receives_case_retry(monkeypatch,code,attempts):
    import subprocess
    calls = []
    def run(cmd, **kw):
        calls.append(kw["input"])
        raise subprocess.CalledProcessError(12 if len(calls)==1 else code,cmd)
    monkeypatch.setattr(steady.classroom.subprocess,"run",run)
    monkeypatch.setattr(steady.classroom.time,"sleep",lambda _:None)
    args = ("local","case-token",[("1","a"),("2","b")],[],list("abcd"))
    assert steady.classroom.infer(*args)==(None,None)
    assert len(calls)==attempts and sum("case-token" in c for c in calls)==1
