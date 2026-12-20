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
        payload, suffix = out.getvalue().encode(), 'csv'
    else:
        payload, suffix = encode(data) + b'\n', 'json'
    return f"v1-{cadence}-{period}-{report['days']}d-{template}.{suffix}", payload


def publish(directory, source, cadence, template, now):
    directory = Path(directory)
    info = directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
        raise ValueError('private directory required')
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
    args = parser.parse_args()
    try:
        raw = sys.stdin.buffer.read(65537)
        if len(raw) > 65536 or os.name != 'posix':
            raise ValueError()
        print(json.dumps(publish(args.directory, json.loads(raw), args.cadence, args.template,
                                 datetime.now(timezone.utc))))
    except FileExistsError:
        parser.error('period already occupied, verify the existing file against its saved digest')
    except (OSError, KeyError, AttributeError, ValueError, TypeError, RecursionError, OverflowError):
        parser.error('cannot archive report, check source, period and private directory')


if __name__ == '__main__':
    main()
