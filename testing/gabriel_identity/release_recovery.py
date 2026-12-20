"""Rehearse rejection after a rebuild. Both projects are disposable and contain generated data."""
import json
import argparse
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
from time import monotonic, time

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from testing.gabriel_identity.installation_journey import connect, request, restore_denied
from tooling.scripts.gabriel_install import Installation, prepare, monitor, valid_duration

SESSION = """
import sys
from gabriel.identity.installation import active,service
from gabriel.identity.checkpoints import read_document
s=service()
token=read_document(active()/'human.json',private=True)['token']
"""


def operator(app, script, *args):
    return app.compose('run', '--rm', '--no-deps', '-T', '--entrypoint', 'python',
                       'operator', '-c', SESSION + script, *args).decode().strip()


def rehearse(root, previous, candidate, objects=1, port=18448):
    if previous == candidate or not __debug__:
        raise ValueError('two distinct images and assertions required')
    password = secrets.token_urlsafe(32)
    original, restored, backup = root/'original', root/'recovery', root/'backup'
    prepare(original, port, previous)
    source = Installation(original)
    try:
        source.start_db()
        owner = source.operator('initialize', dict(organization='Generated rollback', username='owner',
                                                   password=password))
        cookie, _ = connect(original, source, password)
        sample = monitor(source, 85)
        assert not any(item['reason']=='unavailable' for item in sample['alerts']), sample
        evidence = operator(source, """
from uuid import uuid4
import json
ids = []
for i in range(int(sys.argv[1])):
    if i % 64 == 0:
        case=s.create_case(token,f'Generated rollback case {i//64}')
    text = f'Generated rollback evidence {i} ' + ('A' * 98304)
    ids.append(str(s.acquire(token,case['id'],uuid4(),text,'Generated fixture',approved=True)['id']))
print(json.dumps(ids))
""", str(objects))
        verify = """
import json
for i, evidence_id in enumerate(json.loads(sys.argv[1])):
    expected = f'Generated rollback evidence {i} ' + ('A' * 98304)
    assert s.read_evidence(token,evidence_id).reveal() == expected.encode()
print('verified')
"""
        assert len(json.loads(evidence)) == objects
        # Timestamp the commit acknowledgement inside the operator, before Docker teardown.
        marker_code = """
import json,time
marker=s.create_case(token,sys.argv[1])
ack=time.time()
assert marker['id'] in {row['id'] for row in s.list_cases(token)}
print(json.dumps([str(marker['id']),ack]))
"""
        retained, committed = json.loads(operator(source,marker_code,'Generated recovery point'))
        result = source.rebuild(backup, candidate)
        assert result['rebuilt'] and result['image'] == candidate
        # Inject release rejection after migration. Do not downgrade a migrated database.
        rebuilt = Installation(original)
        upgraded, _ = connect(original, rebuilt, password)
        assert request(original, port, '/cases', cookie=cookie)[0] == 403
        assert 'Generated rollback case' in request(original, port, '/cases', cookie=upgraded)[1]
        assert operator(rebuilt, verify, evidence) == 'verified'
        missing, latest = json.loads(operator(rebuilt,marker_code,'Generated after backup'))
        outage = monotonic()
        interrupted = time()
        if not committed < latest <= interrupted:
            raise RuntimeError('inconsistent rehearsal clocks')
        rpo_seconds = interrupted - committed
        rebuilt.stop()
        try:
            rebuilt.verify_backup(backup, original)
        except ValueError as error:
            assert str(error) == 'matching_source_backup_required'
        else:
            raise AssertionError('unexpected cross-image backup acceptance')
        prepare(restored, port+1, previous)
        target = Installation(restored)
        try:
            assert target.config['project'] != source.config['project']
            restore_denied(target, backup, restored, 'original_keys_required')
            for filename in ('database.dump', 'evidence.tar.gz'):
                broken = root / ('truncated-' + filename)
                shutil.copytree(backup, broken)
                damaged = broken / filename
                damaged.chmod(0o600)
                with damaged.open('r+b') as stream:
                    stream.truncate(damaged.stat().st_size // 2)
                restore_denied(target, broken, original, 'backup_digest_mismatch')
            receipt = target.restore(backup, original)
            assert receipt['requires_fresh_login'] and target.operator('receipt') == owner
            fresh, _ = connect(restored, target, password)
            assert request(restored, port+1, '/cases', cookie=cookie)[0] == 403
            assert 'Generated rollback case' in request(restored, port+1, '/cases', cookie=fresh)[1]
            assert operator(target, verify, evidence) == 'verified'
            markers = operator(target, """
records = {str(row['id']):row['title'] for row in s.list_cases(token)}
assert records.get(sys.argv[1]) == 'Generated recovery point'
assert sys.argv[2] not in records
print('verified')
""",retained,missing)
            assert markers == 'verified'
            recovery_seconds = monotonic()-outage
            restore_denied(target, backup, original, 'fresh_restore_target_required')
            next_backup = root / 'after-recovery'
            target.backup(next_backup)
            checked = target.verify_backup(next_backup, restored)
            assert checked['backup_verified'] and checked['measurement']['evidence_objects'] == objects
            return dict(simulated_release_rejection=True, fresh_project=True, prior_cookie_denied=True,
                        wrong_image_denied=True, wrong_keys_denied=True, truncated_archives_denied=2,
                        occupied_target_denied=True, subsequent_backup_verified=True,
                        evidence_verified=True, objects=objects, upgraded_evidence_verified=True, health=sample, previous=previous, candidate=candidate,
                        restore_seconds=receipt['recovery_measurement']['elapsed_seconds'],
                        recovery_seconds=recovery_seconds, rpo_seconds=rpo_seconds,
                        recovered_marker_verified=True, post_snapshot_writes=1, lost_writes=1,
                        snapshot_age_seconds=receipt['recovery_measurement']['snapshot_age_seconds'])
        finally:
            target.compose('down', '--volumes', '--remove-orphans')
    finally:
        source.compose('down', '--volumes', '--remove-orphans')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('previous')
    parser.add_argument('candidate')
    parser.add_argument('--objects', type=int, default=1)
    parser.add_argument('--port', type=int, default=18448)
    parser.add_argument('--max-recovery-seconds',type=int)
    parser.add_argument('--max-snapshot-age-seconds',type=int)
    parser.add_argument('--max-rpo-seconds',type=int)
    options = parser.parse_args()
    thresholds = dict(recovery_seconds=options.max_recovery_seconds,
                      rpo_seconds=(options.max_rpo_seconds if options.max_rpo_seconds is not None
                                   else options.max_snapshot_age_seconds),
                      snapshot_age_seconds=options.max_snapshot_age_seconds)
    if any(limit is not None and limit < 1 for limit in thresholds.values()):
        parser.error('thresholds must be positive')
    if not 1<=options.objects<=1024 or not 1024<=options.port<=65534:
        parser.error('use 1..1024 objects and base port 1024..65534')
    with tempfile.TemporaryDirectory(prefix='gabriel-release-') as temp:
        result = rehearse(Path(temp).resolve(), options.previous, options.candidate, options.objects, options.port)
        missed = []
        for field, limit in thresholds.items():
            if not valid_duration(result.get(field)):
                result[field] = None
                missed.append(field)
            elif limit is not None and result[field] > limit:
                missed.append(field)
        print(json.dumps(dict(result, thresholds=thresholds, missed=missed), allow_nan=False))
        return 2 if missed else 0


if __name__ == '__main__':
    raise SystemExit(main())
