"""Offline evidence signatures. No private keys, account access or activation."""
import argparse
from datetime import datetime, timezone
from collections import Counter
from hashlib import sha1, sha256
import hmac
import json
import os
from pathlib import Path
import re
import stat
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from gabriel.identity.dependency_review import verify_inventory
from gabriel.identity.checkpoints import _unique, _invalid_number
from gabriel.identity.console_compatibility import validate_acceptance_packet
from gabriel.identity.model_evaluation import canonical, digest, evaluate


PURPOSE = 'gabriel-offline-review-v1'
ROLES = {'archive': {'custodian', 'reviewer'}, 'model': {'custodian', 'provider', 'reviewer'},
         'console': {'owner', 'reviewer'}, 'release': {'builder', 'reviewer'}}
REPORTS = {'identity-tests.json', 'focused-identity-tests.json', 'runtime-tests.json', 'foundation.json'}


def require(value):
    if not value:
        raise ValueError('review_binding_invalid')


def hex_value(value, length=64):
    require(type(value) is str and len(value) == length and re.fullmatch('[a-f0-9]+', value))
    return value


def read(path, *, binary=False, limit=8*1024*1024):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit)
        data = stream.read(limit+1)
        require(len(data) == info.st_size)
    if binary:
        return data
    return json.loads(data.decode('utf-8'), object_pairs_hook=_unique, parse_constant=_invalid_number)


def fingerprint(path, limit):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    value = sha256()
    count = 0
    with os.fdopen(fd, 'rb') as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and 0 < info.st_size <= limit)
        for block in iter(lambda: stream.read(1024*1024), b''):
            count += len(block)
            require(count <= limit)
            value.update(block)
    require(count == info.st_size)
    return dict(bytes=count, sha256=value.hexdigest())


def instant(value):
    require(type(value) is str and re.fullmatch(r'\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ', value))
    return datetime.fromisoformat(value.replace('Z', '+00:00'))


def model_evidence(directory, policy):
    corpus, config, runs, reviews = (read(directory/(key+'.json'))
                                     for key in ('corpus', 'configuration', 'runs', 'reviews'))
    require(digest(config) == policy['subject_sha256'])
    result = evaluate(corpus, config, runs, reviews)
    require(result['automated_gate'] == 'pass' and not result['human_follow_up']
            and runs and len(runs) == len(reviews) and all(r['origin'] == 'live_provider' for r in runs))
    require(all(r['reviewer_id'] == policy['signers']['reviewer']['id'] for r in reviews))
    # Reordered observations must not turn the same capture into a different split.
    partitions = {}
    for case in corpus['cases']:
        capture = digest(sorted(' '.join(r['content'].split()) for r in case['observations']))
        require(partitions.setdefault(capture, case['split']) == case['split'])
    return {k: result[k] for k in ('corpus_sha256', 'configuration_sha256', 'runs_sha256', 'reviews_sha256')}


def console_evidence(directory, policy):
    packet = read(directory/'console.json')
    result = validate_acceptance_packet(packet)
    require(result['review_decision'] == 'accepted_read_only'
            and packet['gabriel_source_sha'] == policy['source_sha']
            and packet['runtime_build_digest'] == policy['runtime_sha256']
            and instant(packet['recorded_at']) <= datetime.now(timezone.utc)
            and digest(packet) == policy['subject_sha256'])
    for role in ('owner', 'reviewer'):
        require(packet[role+'_reference_digest'] == policy['signers'][role]['id'])
    references = set(packet['evidence_digests']) | {packet['rollback_digest'], packet['case_fixture_digest']}
    require(len(references) == len(packet['evidence_digests'])+2)
    for key in references:
        require(fingerprint(directory/key, 128*1024*1024)['sha256'] == key)
    return dict(console_packet_sha256=digest(packet), evidence_count=len(references))


def archive_inventory(directory):
    """Bind the exact membership and bytes of one organization's closed archive."""
    require(stat.S_ISDIR(directory.lstat().st_mode))
    files = {}
    for path in directory.iterdir():
        require(len(files) < 4096 and re.fullmatch(
            r'v1-(?:daily-[0-9]{4}-[0-9]{2}-[0-9]{2}|weekly-[0-9]{4}-W[0-9]{2}|monthly-[0-9]{4}-[0-9]{2})'
            r'-(?:1|7|30|90)d-(?:summary\.json|review\.csv)', path.name))
        files[path.name] = fingerprint(path, 65536)
    require(files)
    return dict(purpose='gabriel-report-inventory-v1', files=files)


def archive_evidence(directory, policy):
    inventory = archive_inventory(directory)
    require(digest(inventory) == policy['subject_sha256'])
    return dict(inventory_sha256=digest(inventory), reports=len(inventory['files']))


def checked_source(path, source, trusted_review_sha256):
    """Require the exact output independently generated from the reviewed checkout."""
    raw = read(path, binary=True, limit=64*1024**2)
    report = json.loads(raw.decode('utf-8'), object_pairs_hook=_unique, parse_constant=_invalid_number)
    require(report['source_commit'] == hex_value(source, 40)
            and report['review_status'] == 'STATIC_INPUTS_ONLY'
            and type(report['schema_version']) is int and report['schema_version'] == 1
            and report['production_admitted'] is False and report['external_actions_enabled'] is False)
    files, requirements = report['files'], report['requirements']
    require(type(files) is dict and files and type(requirements) is dict
            and set(requirements) == {f'{prefix}-{i:03}' for prefix,n in (('GAB',46), ('WB',22))
                                      for i in range(1,n+1)})
    for name, item in files.items():
        require(name and not name.startswith('/') and not {'', '.', '..'}.intersection(name.split('/'))
                and (item['kind'], item['mode']) in {('blob','100644'), ('blob','100755'),
                                                     ('blob','120000'), ('commit','160000')}
                and item['disposition'] in ('retain', 'isolate')
                and isinstance(item['basis'], str) and item['basis'].strip())
        hex_value(item['object_id'], 40)
    for row in requirements.values():
        require(type(row) is dict and set(row) == {'source','references','workflow','remaining_checks','scope'}
                and row['source'] in files and row['scope'] in ('Local','Limited','Deferred')
                and all(isinstance(row[k], str) and row[k].strip() for k in ('workflow','remaining_checks'))
                and type(row['references']) is list and row['references']
                and all(ref in files for ref in row['references']))
    require(report['scope_counts'] == Counter(row['scope'] for row in requirements.values())
            and report['file_counts'] == Counter(item['disposition'] for item in files.values()))
    encoded = json.dumps(files, sort_keys=True, separators=(',', ':')).encode()
    inventory = sha256(encoded).hexdigest()
    require(report['source_inventory_sha256'] == inventory)
    # Compare Git's blob identity as well as the independently pinned SHA-256 report.
    lock = Path(__file__).with_name('requirements.txt').read_bytes()
    entry = files['gabriel/identity/requirements.txt']
    require(entry['disposition'] == 'retain' and entry['mode'] == '100644'
            and entry['object_id'] == sha1(b'blob %d\0' % len(lock) + lock, usedforsecurity=False).hexdigest())
    if trusted_review_sha256 is None:
        raise FileNotFoundError('independent source review pin required')
    require(hmac.compare_digest(sha256(raw).hexdigest(), hex_value(trusted_review_sha256)))
    return dict(source_commit=source, review_sha256=trusted_review_sha256,
                inventory_sha256=inventory, requirements_sha256=digest(requirements))


def release_evidence(directory, policy, trusted_review_sha256=None):
    source = checked_source(directory.parent/'implementation-review.json', policy['source_sha'], trusted_review_sha256)
    manifest = read(directory/'manifest.json')
    require(manifest['schema_version'] == 1 and digest(manifest) == policy['subject_sha256']
            and manifest['source_sha'] == policy['source_sha']
            and manifest['purpose'] == 'gabriel-core-test-candidate'
            and all(manifest[k] is False for k in ('production_admitted','external_actions_enabled','model_routes_admitted')))
    images = manifest['images']
    require(len(images) == 3 and {r['role'] for r in images} == {'core','defender','checkpoint-signer'})
    core = next(row for row in images if row['role'] == 'core')
    require(core['image_id'] == 'sha256:'+policy['runtime_sha256']
            and manifest['architecture'] in {'amd64','arm64'}
            and all(row['architecture'] == manifest['architecture'] and row['os'] == 'linux'
                    and re.fullmatch('sha256:[a-f0-9]{64}',row['image_id']) for row in images))
    archive = fingerprint(directory/'images.tar.gz', 4*1024**3)
    require(manifest['archive'] == dict(archive, name='images.tar.gz'))
    reports = manifest['component_reports']
    require(len(reports) == len(REPORTS) and {r['name'] for r in reports} == REPORTS)
    for report in reports:
        data = read(directory/report['name'], binary=True, limit=64*1024**2)
        require(sha256(data).hexdigest() == report['sha256'])
        record = json.loads(data, object_pairs_hook=_unique, parse_constant=_invalid_number)
        counts = record['counts']
        require(record['strict'] is True and record['status'] == 'PASS' and counts == report['counts']
                and all(type(counts[k]) is int for k in ('passed','collected','skipped','failed','errors'))
                and counts['passed'] == counts['collected'] > 0
                and all(counts[k] == 0 for k in ('skipped','failed','errors')))
    require(read(directory/'image-id.txt', binary=True, limit=128).decode().strip() == core['image_id'])
    require(read(directory/'source-sha.txt', binary=True, limit=128).decode().strip() == policy['source_sha'])
    summary = read(directory/'summary.json')
    require(all(type(summary[k]) is int and summary[k] == 0
                for k in ('scan_exit','secret_exit','source_secret_matches')))
    raw = read(directory/'sbom.json', binary=True, limit=256*1024**2)
    inventory = verify_inventory(raw, core['image_id'], manifest['architecture'],
                                 Path(__file__).with_name('requirements.txt').read_bytes())
    rollback = read(directory/'rollback.json', limit=1024**2)
    require(rollback['candidate'] == core['image_id'] and rollback['previous'] != rollback['candidate']
            and re.fullmatch('sha256:[a-f0-9]{64}',rollback['previous']) and rollback['missed'] == [])
    for key in ('simulated_release_rejection','fresh_project','prior_cookie_denied','evidence_verified',
                'subsequent_backup_verified','upgraded_evidence_verified','wrong_image_denied',
                'wrong_keys_denied','occupied_target_denied'):
        require(rollback[key] is True)
    require(rollback['truncated_archives_denied'] == 2 and type(rollback['objects']) is int and rollback['objects'] > 0)
    require(rollback['recovered_marker_verified'] is True and
            all(type(rollback[k]) is int and rollback[k] == 1 for k in ('post_snapshot_writes','lost_writes')))
    for metric in ('recovery_seconds','snapshot_age_seconds','rpo_seconds'):
        limit = rollback['thresholds'][metric]
        require(type(limit) is int and limit > 0 and type(rollback[metric]) in (float,int)
                and 0 <= rollback[metric] <= limit)
    return dict(source=source, manifest_sha256=digest(manifest), security_summary_sha256=digest(summary),
                dependencies=inventory, rollback_sha256=digest(rollback))


def review(directory, policy, trusted_sha256, signatures=None, *, trusted_review_sha256=None):
    """Bind role-specific evidence to a policy pinned independently of the submitted bundle."""
    require(hmac.compare_digest(digest(policy), hex_value(trusted_sha256)))
    require(set(policy) == {'purpose','kind','source_sha','runtime_sha256','subject_sha256',
                            'valid_from','expires_at','signers'} and policy['purpose'] == PURPOSE)
    kind = policy['kind']
    hex_value(policy['source_sha'], 40)
    for key in ('runtime_sha256', 'subject_sha256'):
        hex_value(policy[key])
    require(instant(policy['valid_from']) <= datetime.now(timezone.utc) < instant(policy['expires_at']))
    signers = policy['signers']
    require(type(signers) is dict and set(signers) == ROLES[kind])
    for signer in signers.values():
        require(set(signer) == {'id','public_key'} and type(signer['id']) is str
                and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}', signer['id']))
        hex_value(signer['public_key'])
    for field in ('id','public_key'):
        require(len({r[field] for r in signers.values()}) == len(signers))
    if kind == 'release':
        evidence = release_evidence(directory, policy, trusted_review_sha256)
    else:
        evidence = {'archive': archive_evidence, 'model': model_evidence, 'console': console_evidence}[kind](directory, policy)
    messages = {role: canonical(dict(purpose=PURPOSE, role=role, policy_sha256=trusted_sha256,
                                     evidence=evidence)) for role in signers}
    result = dict(kind=kind, policy_sha256=trusted_sha256, evidence=evidence, signatures_verified=False,
                  production_admitted=False, external_actions_enabled=False, human_acceptance='pending')
    if signatures is None:
        return dict(result, messages_hex={k:v.hex() for k,v in messages.items()})
    require(type(signatures) is dict and set(signatures) == set(signers))
    for role, message in messages.items():
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(signers[role]['public_key']))
        key.verify(bytes.fromhex(hex_value(signatures[role],128)), message)
    return dict(result, signatures_verified=True, verified_roles=sorted(messages))


def check_console_drift(directory,policy,trusted_sha256,signatures,observed):
    """Require a separately signed baseline before comparing a new observation."""
    require(policy['kind']=='console' and signatures is not None)
    result=review(directory,policy,trusted_sha256,signatures)
    baseline=read(directory/'console.json')
    require(digest(baseline)==result['evidence']['console_packet_sha256'])
    validate_acceptance_packet(observed)
    require(instant(baseline['recorded_at'])<=instant(observed['recorded_at'])<=datetime.now(timezone.utc))
    changed=sorted(k for k in baseline if k!='recorded_at' and baseline[k]!=observed[k])
    return dict(result,observed_sha256=digest(observed),observed_signatures_verified=False,
                changed_fields=changed,retest_required=bool(changed),runtime_authority_granted=False,
                action='stop_and_retest' if changed else 'manual_approval_required')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('operation', choices=('messages','verify','archive-inventory'))
    parser.add_argument('evidence_directory', type=Path)
    parser.add_argument('--trusted-review-sha256')
    parser.add_argument('--policy', type=Path)
    parser.add_argument('--trusted-policy-sha256')
    parser.add_argument('--signatures', type=Path)
    parser.add_argument('--observed-console',type=Path)
    args = parser.parse_args()
    try:
        if args.operation == 'archive-inventory':
            require(not any((args.policy,args.trusted_policy_sha256,args.signatures,args.observed_console)))
            inventory = archive_inventory(args.evidence_directory)
            print(json.dumps(dict(inventory=inventory, subject_sha256=digest(inventory)), sort_keys=True))
            return 0
        require(args.policy and args.trusted_policy_sha256)
        require((args.operation == 'verify') == (args.signatures is not None))
        signatures = None
        if args.operation == 'verify':
            signatures = read(args.signatures, limit=65536)
            require(type(signatures) is dict)
        policy=read(args.policy,limit=65536)
        if args.observed_console is None:
            result=review(args.evidence_directory,policy,args.trusted_policy_sha256,signatures,
                          trusted_review_sha256=args.trusted_review_sha256)
        else:
            result=check_console_drift(args.evidence_directory,policy,args.trusted_policy_sha256,
                                       signatures,read(args.observed_console,limit=65536))
    except (ValueError, KeyError, AttributeError, OverflowError, TypeError, RecursionError, OSError, InvalidSignature):
        sys.stderr.write('Review rejected. Check the pinned policy, dates, evidence and independent signatures.\n')
        return 2
    print(json.dumps(result, sort_keys=True))
    return 3 if result.get('retest_required') else 0


if __name__ == '__main__':
    raise SystemExit(main())
