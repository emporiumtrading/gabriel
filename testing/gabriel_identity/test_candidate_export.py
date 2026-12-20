"""Candidate reports must bind one successful, nonempty strict run to the source."""
import importlib.util
import json
from pathlib import Path

import pytest

spec=importlib.util.spec_from_file_location('candidate_export',Path('/repo/tooling/scripts/gabriel_candidate_export.py'))
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def component():
    one = dict(collected=1, passed=1, failed=0, errors=0, skipped=0)
    return dict(schema_version=1, status='PASS', strict=True,
                counts=dict(one, collected=2, passed=2),
                files=[dict(path=f'test_{i}.py', counts=one.copy(), exit_code=0,
                            evidence_error=None) for i in range(2)])


def invalid_components():
    data = component()
    row = data['files'][0]
    yield 'no-files', dict(data, files=[])
    yield 'duplicate-file', dict(data, files=[row, row])
    yield 'bad-version', dict(data, schema_version=True)
    yield 'wrong-total', dict(data, counts=dict(data['counts'], collected=3, passed=3))
    yield 'failed-coverage', dict(data, coverage={'exit_code':1})
    for name, change in (
        ('failed-file', dict(exit_code=1)),
        ('boolean-exit', dict(exit_code=False)),
        ('missing-path', dict(path=' ')),
        ('evidence-error', dict(evidence_error='missing results')),
        ('contradictory-counts', dict(counts=dict(row['counts'],passed=0,failed=1))),
        ('skipped', dict(counts=dict(row['counts'],passed=0,skipped=1))),
        ('empty-file', dict(counts=dict(row['counts'],passed=0,collected=0))),
        ('boolean-count', dict(counts=dict(row['counts'],errors=False))),
        ('unexpected-count', dict(counts=dict(row['counts'],extra=0))),
    ):
        yield name, dict(data,files=[dict(row,**change),data['files'][1]])


@pytest.mark.parametrize('scenario,data', list(invalid_components()))
def test_export_and_dashboard_reject_unsupported_pass(tmp_path,scenario,data):
    from gabriel.identity.release_dashboard import inspect
    path = report(tmp_path, **data)
    with pytest.raises(ValueError):
        module.checked_report(tmp_path,'identity-tests.json','a'*40)
    path.rename(tmp_path/'evidence')
    rows = inspect(tmp_path,'a'*40)
    assert dict((name,state) for name,state,_ in rows)['identity-tests.json']=='failed', scenario


def test_duplicate_json_key_rejected(tmp_path):
    path = report(tmp_path)/'identity-tests.json'
    path.write_bytes(b'{"files":[],'+path.read_bytes()[1:])
    with pytest.raises(ValueError):
        module.checked_report(tmp_path,'identity-tests.json','a'*40)


def report(tmp_path,**updates):
    directory=tmp_path/'run.generated';directory.mkdir()
    (directory/'source-sha.txt').write_text('a'*40+'\n')
    value=component()
    value.update(updates)
    (directory/'identity-tests.json').write_text(json.dumps(value))
    return directory


def test_fresh_nonempty_strict_source_bound_report(tmp_path):
    path=report(tmp_path)
    original,receipt=module.checked_report(tmp_path,'identity-tests.json','a'*40)
    assert original==path/'identity-tests.json' and receipt['counts']['passed']==2 and len(receipt['sha256'])==64


def test_release_evidence_rechecks_archive_reports_and_scanned_image(tmp_path):
    from hashlib import sha256
    from gabriel.identity.review_provenance import REPORTS, digest, release_evidence

    root = tmp_path
    tmp_path = root/'evidence'
    tmp_path.mkdir()
    from hashlib import sha1
    from gabriel.identity import dependency_review
    lock = Path(dependency_review.__file__).with_name('requirements.txt').read_bytes()
    name = 'gabriel/identity/requirements.txt'
    files = {name: dict(basis='selected COPY', mode='100644', kind='blob', disposition='retain',
                        object_id=sha1(b'blob %d\0' % len(lock)+lock, usedforsecurity=False).hexdigest())}
    requirements = {f'{prefix}-{i:03}':dict(references=[name], source=name, workflow=f'Generated {i}',
                                       remaining_checks='Independent review', scope='Local')
                    for prefix,n in (('GAB',46),('WB',22)) for i in range(1,n+1)}
    def inventory(files):
        return sha256(json.dumps(files,sort_keys=True,separators=(',',':')).encode()).hexdigest()
    document = dict(schema_version=1, source_commit='a'*40, review_status='STATIC_INPUTS_ONLY',
                    production_admitted=False, external_actions_enabled=False, files=files,
                    source_inventory_sha256=inventory(files), requirements=requirements,
                    file_counts=dict(retain=1),scope_counts=dict(Local=68))
    path_review = root/'implementation-review.json'
    original_review = json.dumps(document).encode()
    path_review.write_bytes(original_review)
    baseline = sha256(original_review).hexdigest()

    evidence=[]
    counts=component()['counts']
    for name in sorted(REPORTS):
        data=json.dumps(component()).encode()
        (tmp_path/name).write_bytes(data)
        evidence.append(dict(name=name,sha256=sha256(data).hexdigest(),counts=counts))
    images=[dict(role=role,architecture='arm64',os='linux',image_id='sha256:'+str(i)*64)
            for i,role in enumerate(('core','defender','checkpoint-signer'),1)]
    archive=b'generated archive checksum fixture'
    (tmp_path/'images.tar.gz').write_bytes(archive)
    manifest=dict(schema_version=1,purpose='gabriel-core-test-candidate',source_sha='a'*40,
                  architecture='arm64',images=images,component_reports=evidence,production_admitted=False,
                  model_routes_admitted=False,external_actions_enabled=False,
                  archive=dict(name='images.tar.gz',bytes=len(archive),sha256=sha256(archive).hexdigest()))
    policy=dict(subject_sha256=digest(manifest),source_sha='a'*40,runtime_sha256='1'*64)
    (tmp_path/'manifest.json').write_text(json.dumps(manifest))
    (tmp_path/'source-sha.txt').write_text('a'*40)
    (tmp_path/'image-id.txt').write_text(images[0]['image_id'])
    (tmp_path/'summary.json').write_text(json.dumps(dict(scan_exit=0,secret_exit=0,source_secret_matches=0)))
    from gabriel.identity import dependency_review
    pins = dependency_review.locked_versions(Path(dependency_review.__file__).with_name('requirements.txt').read_bytes())
    sbom = dict(source=dict(metadata=dict(imageID=images[0]['image_id'],architecture='arm64',os='linux')),
                artifacts=[dict(name=name,version=version,type='python') for name,version in pins.items()])
    rollback = dict(candidate=images[0]['image_id'],previous='sha256:'+'9'*64,missed=[],objects=1,
                    recovered_marker_verified=True, post_snapshot_writes=1, lost_writes=1, rpo_seconds=15,
                    thresholds=dict(recovery_seconds=30,snapshot_age_seconds=60,rpo_seconds=15), recovery_seconds=10,
                    snapshot_age_seconds=30,simulated_release_rejection=True, fresh_project=True,
                    prior_cookie_denied=True, evidence_verified=True,subsequent_backup_verified=True,
                    upgraded_evidence_verified=True,wrong_image_denied=True,wrong_keys_denied=True,
                    occupied_target_denied=True,truncated_archives_denied=2)
    (tmp_path/'sbom.json').write_text(json.dumps(sbom))
    (tmp_path/'rollback.json').write_text(json.dumps(rollback))
    for filename, changed in [('sbom.json',dict(sbom, artifacts=sbom['artifacts'][1:])),
                              ('rollback.json',dict(rollback,recovery_seconds=31)),
                              ('rollback.json',dict(rollback,rpo_seconds=15.001)),
                              ('rollback.json',dict(rollback,recovered_marker_verified=False)),
                              ('rollback.json',dict(rollback,candidate=rollback['previous']))]:
        path = tmp_path/filename
        original = path.read_bytes()
        path.write_text(json.dumps(changed))
        with pytest.raises(ValueError):
            release_evidence(tmp_path,policy,baseline)
        path.write_bytes(original)
    assert release_evidence(tmp_path,policy,baseline)['manifest_sha256']==digest(manifest)
    from gabriel.identity.release_dashboard import inspect, render
    from gabriel.identity.review_provenance import PURPOSE
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from gabriel.identity.review_provenance import review
    evidence_dir = tmp_path
    source = policy['source_sha']
    assert inspect(root,source)[0][1]=='missing'
    rows = inspect(root, source, trusted_review_sha256=baseline)
    assert rows[0][1]=='passed' and rows[-2][1]=='passed' and rows[-1][1]=='missing'
    assert inspect(root, 'f'*40, trusted_review_sha256=baseline)[0][1]=='stale'
    assert inspect(root, 'f'*40)[-2][1]=='stale'
    keys = {role:Ed25519PrivateKey.generate() for role in ('builder','reviewer')}
    policy.update(purpose=PURPOSE,kind='release',valid_from='2020-01-01T00:00:00Z',expires_at='2099-01-01T00:00:00Z',
                  signers={role:dict(id=role,public_key=k.public_key().public_bytes_raw().hex()) for role,k in keys.items()})
    pin = digest(policy)
    messages = review(evidence_dir,policy,pin,trusted_review_sha256=baseline)['messages_hex']
    (root/'policy.json').write_text(json.dumps(policy))
    (root/'signatures.json').write_text(json.dumps({r:k.sign(bytes.fromhex(messages[r])).hex() for r,k in keys.items()}))
    assert inspect(root,source,pin,baseline)[-1][1]=='passed'
    assert inspect(root,source,'0'*64,baseline)[-1][1]=='failed'
    assert 'Production admission requires separate approval' in render(source,rows)
    from gabriel.identity.release_dashboard import main
    from unittest.mock import patch
    import sys
    args = ['dashboard',str(root),'--source',source,'--trusted-review-sha256',baseline,
            '--trusted-policy-sha256',pin]
    with patch.object(sys,'argv',args):
        assert main()==0
    # Match the manifest and policy to each bad input so a digest mismatch cannot mask it.
    target = evidence_dir/'runtime-tests.json'
    valid_report = target.read_bytes()
    for scenario, bad in invalid_components():
        raw = json.dumps(bad).encode()
        target.write_bytes(raw)
        reports = [dict(r, sha256=sha256(raw).hexdigest(), counts=bad['counts'])
                   if r['name']==target.name else r for r in evidence]
        altered = dict(manifest, component_reports=reports)
        (evidence_dir/'manifest.json').write_text(json.dumps(altered))
        bound = dict(policy, subject_sha256=digest(altered))
        with pytest.raises(ValueError, match='invalid_component_report'):
            review(evidence_dir,bound,digest(bound),trusted_review_sha256=baseline)
        assert inspect(root,source,pin,baseline)[-2][1]=='failed', scenario
        with patch.object(sys,'argv',args):
            assert main()==2
    target.write_bytes(valid_report)
    (evidence_dir/'manifest.json').write_text(json.dumps(manifest))
    with patch.object(sys,'argv',args):
        assert main()==0
    for changed in (dict(document, files={}, source_inventory_sha256=inventory({}), file_counts={}),
                    dict(document, requirements={k:None for k in requirements}),
                    dict(document, requirements=dict(list(requirements.items())[:-1])),
                    dict(document, source_inventory_sha256='0'*64)):
        raw = json.dumps(changed).encode()
        path_review.write_bytes(raw)
        for expected in (baseline,sha256(raw).hexdigest()):
            assert inspect(root,source,pin,expected)[0][1]=='failed'
        with patch.object(sys,'argv',args):
            assert main()==2
    # A structurally valid alternative also needs a new independent review and signatures.
    changed_files = {k:dict(v,basis='different') for k,v in files.items()}
    raw = json.dumps(dict(document, files=changed_files,source_inventory_sha256=inventory(changed_files))).encode()
    path_review.write_bytes(raw)
    assert inspect(root,source,pin,baseline)[0][1]=='failed'
    assert inspect(root,source,pin,sha256(raw).hexdigest())[-1][1]=='failed'
    duplicate = b'{"files":{},'+original_review[1:]
    path_review.write_bytes(duplicate)
    assert inspect(root,source,pin,sha256(duplicate).hexdigest())[0][1]=='failed'
    path_review.unlink()
    assert inspect(root,source,pin,baseline)[0][1]=='missing'
    path_review.write_bytes(original_review)
    (evidence_dir/'images.tar.gz').write_bytes(b'altered')
    assert inspect(root,source,pin,baseline)[-1][1]=='failed'
    (evidence_dir/'images.tar.gz').write_bytes(archive)
    for name in ('image-id.txt','images.tar.gz','identity-tests.json','summary.json'):
        original=(tmp_path/name).read_bytes()
        (tmp_path/name).write_bytes(b'altered')
        with pytest.raises(ValueError):
            release_evidence(tmp_path,policy,baseline)
        (tmp_path/name).write_bytes(original)


@pytest.mark.parametrize('mode',['missing','multiple','source','empty','skip','failure','not_strict'])
def test_unaccepted_reports_fail_closed(tmp_path,mode):
    if mode!='missing':
        directory=report(tmp_path)
        value=json.loads((directory/'identity-tests.json').read_text())
        if mode=='multiple':
            another=tmp_path/'run.old';another.mkdir()
            (another/'identity-tests.json').write_text(json.dumps(value))
        elif mode=='source': (directory/'source-sha.txt').write_text('b'*40)
        elif mode=='empty': value['counts'].update(collected=0,passed=0)
        elif mode=='skip': value['counts'].update(passed=1,skipped=1)
        elif mode=='failure': value['status']='FAIL'
        elif mode=='not_strict': value['strict']=False
        (directory/'identity-tests.json').write_text(json.dumps(value))
    with pytest.raises(ValueError): module.checked_report(tmp_path,'identity-tests.json','a'*40)
