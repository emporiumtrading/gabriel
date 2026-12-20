from datetime import datetime, timedelta, timezone
from hashlib import sha256
import pytest
from tooling.scripts import gabriel_report_archive as archive


@pytest.mark.parametrize('cadence', archive.FORMATS)
@pytest.mark.parametrize('template', ['summary', 'review'])
def test_archive_period_is_exclusive_and_count_only(tmp_path, cadence, template):
    now = datetime(2027, 1, 1, tzinfo=timezone.utc)
    report = dict(version=1, scope='organization_investigations_only', compliance='not_assessed',
                  generated_at=now.isoformat(), days=7, private='never include this',
                  current=dict.fromkeys(archive.REVIEW, 1), period=dict.fromkeys(archive.PERIOD, 2))
    source = dict(report=report, sha256=sha256(archive.encode(report)).hexdigest())
    tmp_path.chmod(0o700)
    receipt = archive.publish(tmp_path, dict(status='ok', result=source), cadence, template, now)
    path = tmp_path / receipt['file']
    assert path.stat().st_mode & 0o777 == 0o400
    assert b'never include' not in path.read_bytes()
    assert (b'opened' in path.read_bytes()) == (template == 'summary')
    with pytest.raises(FileExistsError):
        archive.publish(tmp_path, source, cadence, template, now)
    assert sha256(path.read_bytes()).hexdigest() == receipt['sha256']
    with pytest.raises(ValueError):
        archive.render(source, cadence, template, now + timedelta(days=40))
    report['current']['active_holds'] = '=formula'
    with pytest.raises(ValueError):
        archive.render(source, cadence, template, now)
    source['sha256'] = sha256(archive.encode(report)).hexdigest()
    with pytest.raises(ValueError):
        archive.render(source, cadence, template, now)


@pytest.mark.parametrize('cadence,interval', [('daily', 1), ('weekly', 7), ('monthly', 31)])
def test_schedule_executes_once_per_period_and_retries_failures(tmp_path, cadence, interval):
    from concurrent.futures import ThreadPoolExecutor
    now = datetime(2026, 6, 1, 7, tzinfo=timezone.utc)  # Monday, first of month
    calls = []
    tmp_path.chmod(0o700)

    def fetch(days):
        calls.append(days)
        if len(calls) == 1:
            raise ValueError('unavailable')
        report = dict(version=1, scope='organization_investigations_only', compliance='not_assessed',
                      generated_at=now.isoformat(), days=days, current=dict.fromkeys(archive.REVIEW, 1))
        return dict(report=report, sha256=sha256(archive.encode(report)).hexdigest())

    def tick():
        return archive.scheduled(tmp_path, cadence, 'review', 7, 8, fetch, lambda: now)

    assert tick()['status'] == 'not_due' and not calls
    now += timedelta(hours=1)
    with pytest.raises(ValueError, match='unavailable'):
        tick()
    assert not list(tmp_path.iterdir())
    with ThreadPoolExecutor(max_workers=4) as pool:
        results = list(pool.map(lambda _: tick()['status'], range(4)))
    assert sorted(results) == ['occupied']*3 + ['published']
    assert calls == [7, 7]
    now += timedelta(days=interval)
    assert tick()['status'] == 'published'
    assert len(list(tmp_path.glob('*.csv'))) == 2


def test_independent_closed_archive_verification(tmp_path):
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from cryptography.exceptions import InvalidSignature
    from gabriel.identity.review_provenance import PURPOSE, archive_inventory, digest, review
    keypairs = {role: Ed25519PrivateKey.generate() for role in ('custodian', 'reviewer')}
    path = tmp_path/'v1-daily-2026-05-02-7d-review.csv'
    path.write_bytes(b'counts\n1\n')
    policy = dict(purpose=PURPOSE, kind='archive', source_sha='a'*40, runtime_sha256='b'*64,
                  subject_sha256=digest(archive_inventory(tmp_path)), valid_from='2020-01-01T00:00:00Z',
                  expires_at='2099-01-01T00:00:00Z',
                  signers={r: dict(id=r,public_key=k.public_key().public_bytes_raw().hex())
                           for r,k in keypairs.items()})
    pin = digest(policy)
    messages = review(tmp_path, policy, pin)['messages_hex']
    signatures = {r: k.sign(bytes.fromhex(messages[r])).hex() for r,k in keypairs.items()}
    assert review(tmp_path, policy, pin, signatures)['signatures_verified']
    with pytest.raises(InvalidSignature):
        review(tmp_path, policy, pin, dict(signatures, reviewer=signatures['custodian']))
    with pytest.raises(ValueError):
        review(tmp_path, policy, '0'*64, signatures)
    path.write_bytes(b'counts\n2\n')
    with pytest.raises(ValueError):
        review(tmp_path, policy, pin, signatures)
    path.unlink()
    with pytest.raises(ValueError):
        review(tmp_path, policy, pin, signatures)
