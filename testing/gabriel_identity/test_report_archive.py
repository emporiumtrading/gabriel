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
