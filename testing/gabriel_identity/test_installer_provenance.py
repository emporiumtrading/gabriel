"""Installer build provenance separation and backup matching."""
import base64
import io
from pathlib import Path
import sys
import tarfile

import pytest

sys.path.insert(0,str(Path(__file__).parents[2]/'tooling'/'scripts'))
import gabriel_install as installer


def fake_git(monkeypatch,status):
    values={('rev-parse','HEAD'):'a'*40,('rev-parse','HEAD^{tree}'):'b'*40}
    def output(*arguments):
        if arguments[0]=='status': return status
        return values[arguments]
    monkeypatch.setattr(installer,'git_output',output)


def test_clean_source_provenance_records_commit_and_tree(monkeypatch):
    fake_git(monkeypatch,'')
    assert installer.source_provenance()==dict(source_commit='a'*40,source_tree_sha1='b'*40,provenance_override=None)


def test_uncommitted_source_requires_explicit_recorded_override(monkeypatch):
    fake_git(monkeypatch,' M gabriel/identity/service.py\n')
    with pytest.raises(installer.InstallationUnverifiedSourceRequired,match='uncommitted_source_provenance'):
        installer.source_provenance()
    assert installer.source_provenance(True)==dict(source_commit='a'*40,source_tree_sha1=None,
        provenance_override='uncommitted_source_accepted')


def test_unknown_source_requires_explicit_recorded_override(monkeypatch):
    def unavailable(*arguments):
        raise ValueError('git_source_unavailable')
    monkeypatch.setattr(installer,'git_output',unavailable)
    with pytest.raises(installer.InstallationUnverifiedSourceRequired,match='unknown_source_provenance'):
        installer.source_provenance()
    assert installer.source_provenance(True)==dict(source_commit=None,source_tree_sha1=None,
        provenance_override='unknown_source_accepted')


def test_operator_supplied_image_is_not_attributed_to_source(monkeypatch):
    monkeypatch.setattr(installer,'validate_installation_image',lambda image:'c'*64)
    def forbidden(*arguments):
        raise AssertionError('operator image used git provenance')
    monkeypatch.setattr(installer,'source_provenance',forbidden)
    image,provenance=installer.build_image('sha256:'+'d'*64)
    assert image=='sha256:'+'d'*64
    assert provenance==dict(source_commit=None,source_tree_sha1=None,operator_supplied_image=True,
        image_config_sha256='c'*64,provenance_override=None)


def keyring(directory):
    for name in ('provider','evidence'):
        (directory/name).mkdir()
        installer.write(directory/name/'keyring.json',dict(purpose='evidence-v1',active='k',
            keys={'k':base64.b64encode(b'k'*32).decode()}))


def evidence_archive(path):
    with tarfile.open(path,'w:gz') as archive:
        member=tarfile.TarInfo('./'+'a'*32+'.gbe');member.size=29
        archive.addfile(member,io.BytesIO(b'x'*29))


def backup_fixture(tmp_path,config):
    backup=tmp_path/'backup';keys=tmp_path/'keys'
    backup.mkdir(mode=0o700);keys.mkdir(mode=0o700)
    backup.chmod(0o700);keys.chmod(0o700)
    keyring(keys)
    (backup/'database.dump').write_bytes(b'postgres-custom-dump')
    evidence_archive(backup/'evidence.tar.gz')
    manifest=dict(schema_version=3,purpose='gabriel-quiesced-test-backup-v3',snapshot_at='2026-12-15T00:00:00+00:00',
        image=config['image'],identity={'generated':True},
        files={name:installer.digest(backup/name) for name in ('database.dump','evidence.tar.gz')},
        key_fingerprints={name:installer.digest(keys/name/'keyring.json') for name in ('provider','evidence')},
        **{key:config[key] for key in installer.PROVENANCE_KEYS})
    manifest['manifest_hmac_sha256']=installer.backup_mac(manifest,keys)
    installer.write(backup/'backup.json',manifest)
    return backup,keys


def installation(config):
    row=object.__new__(installer.Installation)
    row.config=config
    return row


def provenance_config(**changes):
    config=dict(schema_version=2,image='sha256:'+'d'*64,source_commit='a'*40,source_tree_sha1='b'*40,
        operator_supplied_image=False,image_config_sha256='c'*64,provenance_override=None)
    config.update(changes)
    return config


def test_versioned_backup_matches_explicit_image_provenance(tmp_path):
    config=provenance_config()
    backup,keys=backup_fixture(tmp_path,config)
    manifest,details=installation(config)._checked_backup(backup,keys,None)
    assert manifest['source_commit']=='a'*40 and manifest['operator_supplied_image'] is False
    assert details['authentication']=='evidence_key_hmac_v2' and details['evidence_objects']==1
    assert details['backup_provenance']['image_config_sha256']=='c'*64


@pytest.mark.parametrize('key,value',[
    ('source_commit','e'*40),('source_tree_sha1','e'*40),('image_config_sha256','f'*64)])
def test_versioned_backup_refuses_conflicting_image_provenance(tmp_path,key,value):
    original=provenance_config()
    backup,keys=backup_fixture(tmp_path,original)
    changed=provenance_config(**{key:value})
    with pytest.raises(ValueError,match='matching_source_backup_required'):
        installation(changed)._checked_backup(backup,keys,None)


@pytest.mark.parametrize('key,value',[
    ('source_commit',None),('source_tree_sha1',None),('operator_supplied_image',True),
    ('provenance_override','uncommitted_source_accepted')])
def test_versioned_backup_allows_less_specific_compatible_target_provenance(tmp_path,key,value):
    original=provenance_config()
    backup,keys=backup_fixture(tmp_path,original)
    changed=provenance_config(**{key:value})
    manifest,details=installation(changed)._checked_backup(backup,keys,None)
    assert manifest['operator_supplied_image'] is False
    assert details['backup_provenance']['source_commit']=='a'*40


def installation_root(tmp_path,config):
    root=tmp_path/'installation';root.mkdir(mode=0o700);root.chmod(0o700)
    installer.write(root/'installation.json',config)
    web=root/'tls';web.mkdir(mode=0o700);web.chmod(0o700)
    for name in ('ca.pem','server.pem','server.key'):
        (web/name).write_text('generated browser TLS artifact\n')
    generation='toolbus-tls'+'-'+('0'*32)
    directory=root/generation;directory.mkdir(mode=0o700);directory.chmod(0o700)
    for name in ('ca.pem','hermes.pem','hermes.key','hermes.token','tools.pem','tools.key','tools.token'):
        (directory/name).write_text('generated test artifact\n')
    installer.write(root/'toolbus-tls.json',{'directory':generation})
    return root


def base_config(**extra):
    config=dict(schema_version=2,purpose='gabriel-local-test-installation-v1',project='gabriel-install-'+'a'*16,
        port=8444,image='sha256:'+'d'*64,production_admitted=False,source_commit='a'*40,source_tree_sha1='b'*40,
        operator_supplied_image=False,image_config_sha256='c'*64,provenance_override=None)
    config.update(extra)
    return config


def test_versioned_installation_manifest_is_accepted(tmp_path):
    app=installer.Installation(installation_root(tmp_path,base_config()))
    assert app.config['schema_version']==2 and app.config['operator_supplied_image'] is False


def test_legacy_installation_manifest_remains_operable_without_new_provenance_claims(tmp_path):
    config=dict(schema_version=1,purpose='gabriel-local-test-installation-v1',project='gabriel-install-'+'a'*16,
        port=8444,image='sha256:'+'d'*64,source='a'*40,production_admitted=False)
    app=installer.Installation(installation_root(tmp_path,config))
    assert app.config['schema_version']==1 and app.config['source']=='a'*40


def test_installation_manifest_rejects_unclear_operator_image_provenance(tmp_path):
    config=base_config(operator_supplied_image=None)
    with pytest.raises(ValueError,match='invalid_installation'):
        installer.Installation(installation_root(tmp_path,config))


def test_controller_built_image_uses_checked_source_provenance(monkeypatch):
    clean=dict(source_commit='a'*40,source_tree_sha1='b'*40,provenance_override=None)
    monkeypatch.setattr(installer,'source_provenance',lambda allow_unverified_source=False:clean)
    monkeypatch.setattr(installer,'run',lambda command:('sha256:'+'d'*64+'\n').encode())
    monkeypatch.setattr(installer,'validate_installation_image',lambda image:'c'*64)
    image,provenance=installer.build_image()
    assert image=='sha256:'+'d'*64
    assert provenance==dict(source_commit='a'*40,source_tree_sha1='b'*40,operator_supplied_image=False,
        image_config_sha256='c'*64,provenance_override=None)


def test_controller_built_image_refuses_source_change_during_build(monkeypatch):
    clean=dict(source_commit='a'*40,source_tree_sha1='b'*40,provenance_override=None)
    changed=dict(source_commit='a'*40,source_tree_sha1=None,provenance_override='uncommitted_source_accepted')
    answers=iter((clean,changed))
    monkeypatch.setattr(installer,'source_provenance',lambda allow_unverified_source=False:next(answers))
    monkeypatch.setattr(installer,'run',lambda command:('sha256:'+'d'*64+'\n').encode())
    with pytest.raises(ValueError,match='source_changed_during_build'):
        installer.build_image(allow_unverified_source=True)


def test_legacy_installation_still_accepts_matching_legacy_backup(tmp_path):
    keys=tmp_path/'legacy-keys';backup=tmp_path/'legacy-backup'
    keys.mkdir(mode=0o700);backup.mkdir(mode=0o700);keys.chmod(0o700);backup.chmod(0o700)
    keyring(keys)
    (backup/'database.dump').write_bytes(b'postgres-custom-dump')
    evidence_archive(backup/'evidence.tar.gz')
    config=dict(schema_version=1,image='sha256:'+'d'*64,source='a'*40)
    manifest=dict(schema_version=2,purpose='gabriel-quiesced-test-backup-v2',snapshot_at='2026-12-15T00:00:00+00:00',
        image=config['image'],source=config['source'],identity={'generated':True},
        files={name:installer.digest(backup/name) for name in ('database.dump','evidence.tar.gz')},
        key_fingerprints={name:installer.digest(keys/name/'keyring.json') for name in ('provider','evidence')})
    manifest['manifest_hmac_sha256']=installer.backup_mac(manifest,keys)
    installer.write(backup/'backup.json',manifest)
    row=object.__new__(installer.Installation);row.config=config
    matched,details=row._checked_backup(backup,keys,None)
    assert matched['source']=='a'*40 and details['authentication']=='evidence_key_hmac_v2'


def test_preflight_collects_redacted_failures_without_creating_state(tmp_path, monkeypatch):
    def unavailable(*args, **kwargs):
        raise OSError("private host detail")
    monkeypatch.setattr(installer, 'run', unavailable)
    monkeypatch.setattr(installer, 'source_provenance', unavailable)
    target = tmp_path / 'missing' / 'pilot'
    result = installer.installation_preflight(target, 443, None)
    assert not result['ready_for_prepare'] and not result['production_admitted']
    assert {row['code'] for row in result['issues']} == {
        'docker_unavailable', 'compose_unavailable', 'parent_unavailable',
        'invalid_port', 'source_unverified'}
    assert 'private host detail' not in str(result)
    assert not target.parent.exists()


def test_preflight_checks_port_and_version_without_changing_existing_target(tmp_path, monkeypatch):
    import socket
    monkeypatch.setattr(installer, 'run', lambda *args, **kwargs: b'1.29.2')
    with socket.socket() as listener:
        listener.bind(('127.0.0.1', 0))
        result = installer.installation_preflight(tmp_path, listener.getsockname()[1], 'bad')
    assert {row['code'] for row in result['issues']} == {
        'port_unavailable', 'target_exists', 'compose_unavailable', 'image_unavailable'}
    assert not list(tmp_path.iterdir())
    assert result['parent_free_bytes'] >= 0
    assert result['next_step'].startswith(result['issues'][0]['guidance'])


def test_authenticated_backup_key_dependencies(tmp_path):
    from gabriel_backup_keys import dependencies
    config = provenance_config()
    backup, keys = backup_fixture(tmp_path, config)
    pair = installation(config), backup, keys
    result = dependencies('k', [pair])
    assert result['dependent_backups'] == 1 and result['backups'][0]['authenticates_manifest']
    assert not dependencies('other', [pair])['physical_key_deletion_authorized']
    assert not dependencies('other', [pair])['dependent_backups']
    with pytest.raises(ValueError):
        dependencies('k', [pair, pair])
    (backup/'database.dump').write_bytes(b'changed')
    with pytest.raises(ValueError):
        dependencies('k', [pair])
