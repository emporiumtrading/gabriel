#!/usr/bin/env python3
"""Check reviewed Alpine package pins in Gabriel Dockerfiles against the pin record."""
import argparse
import json
from pathlib import Path
import re
import sys

REPO = Path(__file__).resolve().parents[2]
RECORD = REPO / 'gabriel/security/alpine-pins.json'
PIN = re.compile(r'(?<![A-Za-z0-9+_.=-])([a-z0-9+_.-]+)=([0-9][A-Za-z0-9+_.-]*-r[0-9]+)')
ARCH_VARS = {
    'apk_pin': ('apk-tools', 'libapk'),
    'busybox_pin': ('busybox', 'busybox-binsh', 'ssl_client'),
    'sqlite_pin': ('sqlite-libs',),
    'krb5_pin': ('krb5-libs',),
}
ARCH_ASSIGN = re.compile(
    r'(amd64|arm64)\)\s+((?:(?:apk_pin|busybox_pin|sqlite_pin|krb5_pin)=[0-9][^\s]+(?:\s+|$))+)'
)
VAR_ASSIGN = re.compile(r'(apk_pin|busybox_pin|sqlite_pin|krb5_pin)=([0-9][^\s]+)')


def require(condition, message):
    if not condition:
        raise ValueError(message)


def dockerfile_pins(path):
    text = (REPO / path).read_text()
    found = {'amd64': {}, 'arm64': {}, 'shared': {}}
    for match in ARCH_ASSIGN.finditer(text):
        arch = match.group(1)
        for name, version in VAR_ASSIGN.findall(match.group(2)):
            for package in ARCH_VARS[name]:
                previous = found[arch].get(package)
                require(previous in (None, version), f'{path} repeats conflicting {package} pins')
                found[arch][package] = version
    for package, version in PIN.findall(text):
        if package in ARCH_VARS or package.endswith('_pin'):
            continue
        previous = found['shared'].get(package)
        require(previous in (None, version), f'{path} repeats conflicting {package} pins')
        found['shared'][package] = version
    return found


def review(record_path=RECORD):
    record = json.loads(record_path.read_text())
    require(record.get('schema_version') == 1 and record.get('alpine') == '3.24', 'unexpected pin record')
    images = record.get('images')
    require(isinstance(images, dict) and images, 'pin record missing images')
    report = {}
    for path, expected in images.items():
        actual = dockerfile_pins(path)
        require(actual['shared'] == expected['shared'], f'{path} shared pins drifted from the record')
        for arch in ('amd64', 'arm64'):
            require(actual[arch] == expected['architectures'][arch],
                    f'{path} {arch} pins drifted from the record')
        report[path] = actual
    return dict(schema_version=1, alpine=record['alpine'], images=report, production_admitted=False)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--record', type=Path, default=RECORD)
    args = parser.parse_args(argv)
    try:
        print(json.dumps(review(args.record), sort_keys=True))
        return 0
    except (OSError, ValueError, KeyError, json.JSONDecodeError) as exc:
        print(json.dumps(dict(status='denied', code=str(exc))), file=sys.stderr)
        return 1


if __name__ == '__main__':
    raise SystemExit(main())
