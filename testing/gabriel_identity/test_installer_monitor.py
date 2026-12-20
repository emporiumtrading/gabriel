"""Generated local monitor and recovery decision controls."""
from pathlib import Path
from types import SimpleNamespace
import json
import sys

import pytest

sys.path.insert(0,str(Path(__file__).parents[2]/'tooling'/'scripts'))
import gabriel_install as installer


@pytest.mark.parametrize('age,duration,allowed', [
    (120,60,True), (None,60,False), (120.01,60,False), (119,61,False), (119,None,False)])
def test_objective_gate(age,duration,allowed):
    result = dict(recovery_measurement=dict(snapshot_age_seconds=age,elapsed_seconds=duration))
    installer.compare_recovery_targets(result,SimpleNamespace(max_snapshot_minutes=2,max_restore_minutes=1))
    assert installer.recovery_gate(result) is allowed


def test_cli_keeps_verified_result_but_denies_missed_objective(tmp_path, monkeypatch, capsys):
    class Fake:
        def __init__(self,root):
            assert root == tmp_path

        def verify_backup(self,*args,**kwargs):
            return dict(backup_verified=True,measurement=dict(snapshot_age_seconds=61))

    tmp_path.chmod(0o700)
    monkeypatch.setattr(installer,'Installation',Fake)
    monkeypatch.setattr(sys,'argv',['installer','verify-backup',str(tmp_path),'--backup',str(tmp_path/'backup'),
                                    '--keys-from',str(tmp_path),'--max-snapshot-minutes','1','--enforce-targets'])
    assert installer.main() == 2
    output = json.loads(capsys.readouterr().out)
    assert output['status']=='target_missed' and output['result']['backup_verified']


def test_missing_services_create_redacted_local_alerts(tmp_path):
    def unavailable(*args,**kwargs):
        raise OSError('private service output')
    result = installer.monitor(SimpleNamespace(root=tmp_path,compose=unavailable),85)
    assert 'private service output' not in str(result)
    assert {r['metric'] for r in result['alerts'] if r['reason']=='unavailable'} == {
        'database_connections','database_storage','evidence_storage','container_cpu','container_memory'}
    assert all(r['guidance'] for r in result['alerts'])


def test_threshold_inclusive():
    gauges = dict(controller_storage=34,evidence_storage=30,database_connections=0,
                  database_storage=84.9,container_cpu=85,container_memory=30)
    rows = installer.health_alerts(gauges,85)
    assert [r['metric'] for r in rows] == ['container_cpu']


def test_open_ongoing_recovered_and_threshold_reset(tmp_path):
    installation = SimpleNamespace(root=tmp_path,config={'project':'generated'})
    active = dict(threshold_percent=85,alerts=[dict(metric='container_cpu',reason='threshold')])
    healthy = dict(threshold_percent=85,alerts=[])
    assert installer.record_health(installation,active)['opened'] == ['container_cpu']
    assert installer.record_health(installation,active)['ongoing'] == ['container_cpu']
    assert installer.record_health(installation,healthy)['recovered'] == ['container_cpu']
    assert installer.record_health(installation,healthy)['recovered'] == []
    installer.record_health(installation,active)
    raised = installer.record_health(installation,dict(healthy,threshold_percent=95))
    assert raised['baseline_reset'] and not raised['recovered']
    assert (tmp_path/'monitor-state.json').stat().st_mode & 0o777 == 0o600


@pytest.mark.parametrize('metric', ['rpo_seconds','recovery_seconds','snapshot_age_seconds'])
@pytest.mark.parametrize('value,status', [
    (59.9,0), (60,0), (60.01,2), (None,2), ('missing',2), ('unknown',2),
    (float('nan'),2), (float('inf'),2), (-1,2), (True,2)])
def test_rehearsal_cli_exits_strictly_at_objective_boundary(metric,value,status,monkeypatch,capsys):
    from testing.gabriel_identity import release_recovery as lab
    result = dict(recovery_seconds=1,rpo_seconds=1,snapshot_age_seconds=1,
                  recovered_marker_verified=True,post_snapshot_writes=1,lost_writes=1)
    if value == 'missing':
        result.pop(metric)
    else:
        result[metric] = value
    monkeypatch.setattr(lab,'rehearse',lambda *args: result)
    monkeypatch.setattr(sys,'argv',['lab','previous','next','--max-rpo-seconds','60',
                                    '--max-recovery-seconds','60','--max-snapshot-age-seconds','60'])
    assert lab.main() == status
    output = json.loads(capsys.readouterr().out)
    assert output['missed'] == ([metric] if status else [])
    if not installer.valid_duration(value):
        assert output[metric] is None


@pytest.mark.parametrize('bad', [None,True,-1,'unknown',float('nan'),float('inf')])
def test_installer_rejects_indeterminate_objectives(bad):
    result = dict(recovery_measurement=dict(snapshot_age_seconds=bad,elapsed_seconds=bad))
    installer.compare_recovery_targets(result,SimpleNamespace(max_snapshot_minutes=1,max_restore_minutes=1))
    assert not installer.recovery_gate(result)
    json.dumps(result,allow_nan=False)


def test_restart_restores_only_matching_project_state(tmp_path):
    active = dict(threshold_percent=85,alerts=[dict(metric='container_cpu',reason='threshold')])
    healthy = dict(threshold_percent=85,alerts=[])
    def restart(project):
        return SimpleNamespace(root=tmp_path,config={'project':project})
    assert installer.record_health(restart('project-a'),active)['opened'] == ['container_cpu']
    assert installer.record_health(restart('project-a'),healthy)['recovered'] == ['container_cpu']
    installer.record_health(restart('project-a'),active)
    changed = installer.record_health(restart('project-b'),healthy)
    assert changed['baseline_reset'] and not changed['recovered'] and not changed['ongoing']


@pytest.mark.parametrize('corruption', [
    dict(active={'unknown':'threshold'}),dict(active={'container_cpu':'secret'}),
    dict(checked_at='broken'),dict(threshold_percent=True),dict(version=True),
    dict(project=''),dict(unexpected='secret'),None])
def test_corrupt_monitor_state_fails_without_replacing_original(tmp_path,corruption):
    app = SimpleNamespace(root=tmp_path,config={'project':'generated'})
    sample = dict(threshold_percent=85,alerts=[])
    installer.record_health(app,sample)
    path = tmp_path/'monitor-state.json'
    raw = json.dumps(dict(json.loads(path.read_text()),**corruption)) if corruption else '{'
    path.write_text(raw)
    with pytest.raises(ValueError):
        installer.record_health(app,sample)
    assert path.read_text() == raw
