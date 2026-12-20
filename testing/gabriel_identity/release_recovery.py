"""Rehearse rejection after a rebuild. Both projects are disposable and contain generated data."""
import json
from pathlib import Path
import secrets
import shutil
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from testing.gabriel_identity.installation_journey import connect, request, restore_denied
from tooling.scripts.gabriel_install import Installation, prepare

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


def rehearse(root, previous, candidate):
    if previous == candidate or not __debug__:
        raise ValueError('two distinct images and assertions required')
    password = secrets.token_urlsafe(32)
    original, restored, backup = root/'original', root/'recovery', root/'backup'
    prepare(original, 18448, previous)
    source = Installation(original)
    try:
        source.start_db()
        owner = source.operator('initialize', dict(organization='Generated rollback', username='owner',
                                                   password=password))
        cookie, _ = connect(original, source, password)
        evidence = operator(source, """
from uuid import uuid4
case=s.create_case(token,'Generated rollback case')
print(s.acquire(token,case['id'],uuid4(),'Generated rollback evidence','Generated fixture',approved=True)['id'])
""")
        result = source.rebuild(backup, candidate)
        assert result['rebuilt'] and result['image'] == candidate
        # Inject release rejection after migration. Do not downgrade a migrated database.
        rebuilt = Installation(original)
        rebuilt.stop()
        try:
            rebuilt.verify_backup(backup, original)
        except ValueError as error:
            assert str(error) == 'matching_source_backup_required'
        else:
            raise AssertionError('unexpected cross-image backup acceptance')
        prepare(restored, 18449, previous)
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
            assert request(restored, 18449, '/cases', cookie=cookie)[0] == 403
            assert 'Generated rollback case' in request(restored, 18449, '/cases', cookie=fresh)[1]
            assert operator(target, """
assert s.read_evidence(token,sys.argv[1]).reveal()==b'Generated rollback evidence'
print('verified')
""", evidence) == 'verified'
            restore_denied(target, backup, original, 'fresh_restore_target_required')
            next_backup = root / 'after-recovery'
            target.backup(next_backup)
            checked = target.verify_backup(next_backup, restored)
            assert checked['backup_verified'] and checked['measurement']['evidence_objects'] == 1
            return dict(simulated_release_rejection=True, fresh_project=True, prior_cookie_denied=True,
                        wrong_image_denied=True, wrong_keys_denied=True, truncated_archives_denied=2,
                        occupied_target_denied=True, subsequent_backup_verified=True,
                        evidence_verified=True, previous=previous, candidate=candidate,
                        restore_seconds=receipt['recovery_measurement']['elapsed_seconds'])
        finally:
            target.compose('down', '--volumes', '--remove-orphans')
    finally:
        source.compose('down', '--volumes', '--remove-orphans')


if __name__ == '__main__':
    with tempfile.TemporaryDirectory(prefix='gabriel-release-') as temp:
        print(json.dumps(rehearse(Path(temp).resolve(), *sys.argv[1:])))
