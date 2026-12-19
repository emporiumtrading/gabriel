"""Candidate reports must bind one successful, nonempty strict run to the source."""
import importlib.util
import json
from pathlib import Path

import pytest

spec=importlib.util.spec_from_file_location('candidate_export',Path('/repo/tooling/scripts/gabriel_candidate_export.py'))
module=importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)


def report(tmp_path,**updates):
    directory=tmp_path/'run.generated';directory.mkdir()
    (directory/'source-sha.txt').write_text('a'*40+'\n')
    value=dict(status='PASS',strict=True,counts=dict(collected=2,passed=2,failed=0,errors=0,skipped=0))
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

    evidence=[]
    counts=dict(collected=1,passed=1,skipped=0,failed=0,errors=0)
    for name in sorted(REPORTS):
        data=json.dumps(dict(status='PASS',strict=True,counts=counts)).encode()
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
    for file in ('sbom.json','rollback.json'):
        (tmp_path/file).write_text('{"origin":"generated"}')
    assert release_evidence(tmp_path,policy)['manifest_sha256']==digest(manifest)
    for name in ('image-id.txt','images.tar.gz','identity-tests.json','summary.json'):
        original=(tmp_path/name).read_bytes()
        (tmp_path/name).write_bytes(b'altered')
        with pytest.raises(ValueError):
            release_evidence(tmp_path,policy)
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
