"""Check a Syft core image inventory against the pinned Python runtime."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import re


def package_name(name):
    return re.sub(r'[-_.]+', '-', name).lower()


def locked_versions(raw):
    lines = raw.decode().replace('\\\n',' ').splitlines()
    entries = [line.strip() for line in lines if line.strip() and not line.startswith('#')]
    if not entries or entries.pop(0) != '--require-hashes':
        raise ValueError('hashed lock required')
    result = {}
    for spec in entries:
        match = re.fullmatch(r'([A-Za-z0-9_.-]+)(?:\[[a-zA-Z0-9_,-]+\])?==([^\s]+)(?:\s+--hash=sha256:[a-f0-9]{64})+', spec)
        if not match or package_name(match[1]) in result:
            raise ValueError('unexpected dependency pin')
        result[package_name(match[1])] = match[2]
    if not result:
        raise ValueError('empty dependency lock')
    return result


def unique(pairs):
    result = dict(pairs)
    if len(result) != len(pairs):
        raise ValueError('duplicate inventory field')
    return result


def verify_inventory(raw, image, architecture, lock):
    if not re.fullmatch('sha256:[a-f0-9]{64}', image) or architecture not in ('arm64', 'amd64'):
        raise ValueError('invalid core image')
    sbom = json.loads(raw, object_pairs_hook=unique)
    meta = sbom['source']['metadata']
    if (meta['imageID'],meta['architecture'],meta['os']) != (image,architecture,'linux'):
        raise ValueError('scanned image mismatch')
    actual = {}
    for item in sbom['artifacts']:
        if item['type'] == 'python':
            name = package_name(item['name'])
            if name in actual:
                raise ValueError('duplicate installed Python dependency')
            actual[name] = item['version']
    if actual != locked_versions(lock):
        raise ValueError('installed Python dependencies differ from reviewed lock')
    return dict(python_packages=len(actual), lock_sha256=sha256(lock).hexdigest(),
                sbom_sha256=sha256(raw).hexdigest(), image_id=image, architecture=architecture)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('scan_directory',type=Path)
    root = parser.parse_args().scan_directory
    result = verify_inventory((root/'sbom.json').read_bytes(), (root/'image-id.txt').read_text().strip(),
                              (root/'architecture.txt').read_text().strip(),
                              Path(__file__).with_name('requirements.txt').read_bytes())
    print(json.dumps(result,sort_keys=True))
