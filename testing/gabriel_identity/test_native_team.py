from pathlib import Path
import sys
from types import SimpleNamespace

import pytest

from tooling.scripts.gabriel_native_team import NativeTeam
from tooling.scripts.gabriel_workbench_team import ready, private_queues

sys.path.insert(0, str(Path(__file__).parents[2]/"tooling"/"scripts"))
from gabriel_install import Installation


def test_live_marker_and_empty_queues(tmp_path):
    root = tmp_path/"team"
    root.mkdir(mode=0o700)
    for name in ("priority", "reviews"):
        (root/name).mkdir(mode=0o700)
    install = SimpleNamespace(root=tmp_path/"install", env={}, command=[])
    with ready(root):
        Installation.attach_local_team(install, root)
        assert len(install.command) == 4
        assert install.env["GABRIEL_DEVICE_QUEUE"] == str(root/"reviews")
        (root/"reviews"/"old").touch()
        with pytest.raises(ValueError, match="not_empty"):
            Installation.attach_local_team(install, root)
        (root/"reviews"/"old").unlink()
    assert not (root/"ready").exists()
    (root/"ready").touch(mode=0o600)
    (root/"ready").write_bytes(b"gabriel-native-team-v1")
    with pytest.raises(ValueError, match="not_running"):
        Installation.attach_local_team(install, root)
    with pytest.raises(ValueError):
        private_queues(root/"reviews", root/"reviews")
    (root/"priority").chmod(0o755)
    with pytest.raises(ValueError):
        private_queues(root/"priority", root/"reviews")


@pytest.mark.parametrize("failure", ["role","input","ref","index","other","none"])
def test_bound_role_review(tmp_path, failure):
    team = NativeTeam("sha256:"+"a"*64, sys.executable, tmp_path)
    team.worker = True
    sent = {}
    team._send = lambda **data: sent.update(data)
    team.__exit__ = lambda: sent.update(closed=True)
    def reply(timeout):
        if "index" not in sent:
            return dict(inference="changed" if failure=="input" else sent["prompt"])
        return dict(decision=dict(role="threat_hunting" if failure=="other" else sent["role"],
                                  index=sent["index"], ref=sent["ref"]))
    team._read = reply
    role = "unknown" if failure=="role" else "alert_triage"
    def run():
        return team.select(role, dict(task="review", observations=[{},{}], options=[{}]*4),
                           lambda p: (4 if failure=="index" else 1, True if failure=="ref" else 0))
    if failure=="none":
        assert run() == (1,0)
        assert team.completed == {role:1}
    else:
        with pytest.raises((RuntimeError, ValueError)):
            run()
        assert not team.completed
        assert not sent or sent["closed"]


@pytest.mark.parametrize("action", ["cancel", "replace", "delete"])
def test_no_late_advice(tmp_path, monkeypatch, action):
    from threading import Event
    from tooling.scripts import gabriel_device_review as worker
    stop = Event()
    path = tmp_path/("e"*32+".specialist")
    worker.publish(path, {"version":1})

    def delayed(model, packet):
        assert packet == {"version":1}
        if action == "cancel":
            stop.set()
        else:
            path.unlink()
            if action == "replace":
                worker.publish(path, {"version":2})
        return 0

    monkeypatch.setattr(worker, "advise", delayed)
    monkeypatch.setattr(worker, "time", SimpleNamespace(sleep=lambda _: stop.set()))
    worker.serve(tmp_path, None, stop)
    assert not path.with_suffix(".advice").exists()


def test_participation_requires_distinct_roles_and_complete_counts():
    from testing.gabriel_browser.native_results import CHARTERS, validate_counts
    counts = {r:2 for r in CHARTERS}
    counts["supervisor"] = 20
    validate_counts(counts, 45, 13, 1)
    with pytest.raises(ValueError):
        validate_counts(counts, 45, 13, 0)
    counts["unknown"] = counts.pop("alert_triage")
    with pytest.raises(ValueError):
        validate_counts(counts, 45, 13, 1)
