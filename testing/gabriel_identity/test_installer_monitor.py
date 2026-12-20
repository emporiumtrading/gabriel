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
