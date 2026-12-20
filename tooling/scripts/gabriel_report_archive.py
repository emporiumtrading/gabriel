"""Publish one count-only snapshot per UTC period in a private, single-organization directory."""
import argparse
import csv
from datetime import datetime, timezone
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import stat
import sys
import tempfile

PERIOD = ('opened', 'evidence_registered', 'completed_exports', 'local_reviews')
REVIEW = ('active_holds', 'pending_exports', 'exports_without_disposition', 'pending_purges',
          'held_pending_purges', 'pending_model_reviews')
FORMATS = {'daily': '%Y-%m-%d', 'weekly': '%G-W%V', 'monthly': '%Y-%m'}


def encode(data):
    return json.dumps(data, sort_keys=True, separators=(',', ':'), ensure_ascii=False, allow_nan=False).encode()


def render(source, cadence, template, now):
    if source.get('status') == 'ok':
        source = source['result']
    report = source['report']
    digest = sha256(encode(report)).hexdigest()
    if (source['sha256'] != digest or report['version'] != 1 or report['compliance'] != 'not_assessed'
            or report['scope'] != 'organization_investigations_only'
            or type(report['days']) is not int or report['days'] not in (1, 7, 30, 90)):
        raise ValueError('invalid report')
    generated = datetime.fromisoformat(report['generated_at'])
    if generated.tzinfo is None:
        raise ValueError('timezone required')
    generated = generated.astimezone(timezone.utc)
    period = generated.strftime(FORMATS[cadence])
    if period != now.astimezone(timezone.utc).strftime(FORMATS[cadence]) or generated > now:
        raise ValueError('current period required')
    counts = {key: report['current'][key] for key in REVIEW}
    if template == 'summary':
        counts.update({key: report['period'][key] for key in PERIOD})
    if any(type(value) is not int or value < 0 for value in counts.values()):
        raise ValueError('invalid count')
    data = dict(version=1, generated_at=generated.isoformat(), window_days=report['days'],
                cadence=cadence, period=period, template=template, source_sha256=digest,
                compliance='not_assessed', external_copy_deletion_verified=False, **counts)
    if template == 'review':
        out = io.StringIO()
        writer = csv.DictWriter(out, fieldnames=list(data))
        writer.writeheader()
        writer.writerow(data)
        payload = out.getvalue().encode()
    else:
        payload = encode(data) + b'\n'
    return filename(cadence, period, report['days'], template), payload


def filename(cadence, period, days, template):
    suffix = 'csv' if template == 'review' else 'json'
    return f'v1-{cadence}-{period}-{days}d-{template}.{suffix}'


def private_directory(directory):
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('private directory required')


def scheduled(directory, cadence, template, days, hour, fetch, clock):
    """One scheduler tick. After the UTC hour, catch up only for the current period."""
    import fcntl
    private_directory(directory)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        now = clock().astimezone(timezone.utc)
        first = (cadence == 'daily' or (cadence == 'weekly' and now.weekday() == 0)
                 or (cadence == 'monthly' and now.day == 1))
        if first and now.hour < hour:
            return dict(status='not_due')
        period = now.strftime(FORMATS[cadence])
        name = filename(cadence, period, days, template)
        try:
            info = (directory/name).lstat()
        except FileNotFoundError:
            pass
        else:
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                    or stat.S_IMODE(info.st_mode) != 0o400 or not info.st_size):
                raise ValueError('unexpected archive entry')
            return dict(status='occupied', file=name, integrity_verified=False)
        snapshot = fetch(days)
        after = clock().astimezone(timezone.utc)
        if after.strftime(FORMATS[cadence]) != period or snapshot['report']['days'] != days:
            raise ValueError('period or window changed')
        return dict(status='published', **publish(directory, snapshot, cadence, template, after))
    finally:
        os.close(fd)


def fetch_report(token_file, days):
    from gabriel.identity.cli import read_secret
    from gabriel.identity.operations import organization_report
    from gabriel.identity.service import IdentityService, IdentityError
    try:
        service = IdentityService(read_secret(os.environ['GABRIEL_IDENTITY_DSN_FILE']))
        return organization_report(service, read_secret(token_file, 128), days)
    except IdentityError:
        raise ValueError('report denied') from None


def publish(directory, source, cadence, template, now):
    directory = Path(directory)
    private_directory(directory)
    name, payload = render(source, cadence, template, now)
    with tempfile.NamedTemporaryFile(dir=directory) as tmp:
        tmp.write(payload)
        tmp.flush()
        os.fchmod(tmp.fileno(), 0o400)
        os.fsync(tmp.fileno())
        os.link(tmp.name, directory / name)
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return dict(file=name, sha256=sha256(payload).hexdigest())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory', type=Path)
    parser.add_argument('--cadence', choices=FORMATS, required=True)
    parser.add_argument('--template', choices=('summary', 'review'), required=True)
    parser.add_argument('--scheduled', action='store_true')
    parser.add_argument('--token-file')
    parser.add_argument('--days', type=int, choices=(1,7,30,90))
    parser.add_argument('--utc-hour', type=int, choices=range(24))
    args = parser.parse_args()
    options = (args.token_file, args.days, args.utc_hour)
    if args.scheduled and any(x is None for x in options):
        parser.error('scheduled mode requires --token-file, --days and --utc-hour')
    if not args.scheduled and any(x is not None for x in options):
        parser.error('schedule options require --scheduled')
    try:
        if args.scheduled:
            result = scheduled(args.directory, args.cadence, args.template, args.days, args.utc_hour,
                               lambda days: fetch_report(args.token_file, days),
                               lambda: datetime.now(timezone.utc))
            print(json.dumps(result))
            return
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536 or os.name != 'posix':
            raise ValueError()
        print(json.dumps(publish(args.directory, json.loads(raw), args.cadence, args.template,
                                 datetime.now(timezone.utc))))
    except FileExistsError:
        parser.error('period already occupied, verify the existing file against its saved digest')
    except (ImportError, OSError, KeyError, AttributeError, ValueError, TypeError, RecursionError, OverflowError):
        parser.error('cannot archive report, check source, period and private directory')


if __name__ == '__main__':
    main()
