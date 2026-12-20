"""Read-only inventory of retained backup keyrings. No database or key deletion."""
import argparse
import json
from pathlib import Path
import re

from gabriel_install import Installation, verified_payload


def dependencies(key_id, pairs):
    if not re.fullmatch(r'[a-z0-9][a-z0-9_-]{0,63}', key_id) or not 1 <= len(pairs) <= 1024:
        raise ValueError('invalid key inventory request')
    rows = []
    seen = set()
    for installation, backup, keys in pairs:
        manifest, details = installation._checked_backup(backup, keys, None)
        if details['authentication'] != 'evidence_key_hmac_v2':
            raise ValueError('authenticated backups required')
        ring_digest = manifest['key_fingerprints']['evidence']
        ring = json.loads(verified_payload(keys/'evidence'/'keyring.json', ring_digest, 65536))
        reference = (manifest['snapshot_at'], ring_digest, tuple(sorted(manifest['files'].items())))
        if reference in seen:
            raise ValueError('duplicate backup')
        seen.add(reference)
        # Restore requires the exact original ring, even after live objects are rewrapped.
        rows.append(dict(snapshot_at=manifest['snapshot_at'], keyring_sha256=ring_digest,
                         key_in_required_ring=key_id in ring['keys'], authenticates_manifest=key_id == ring['active'],
                         evidence_objects=details['evidence_objects']))
    return dict(key_id=key_id, scope='supplied_authenticated_backups_only', backups=rows,
                dependent_backups=sum(item['key_in_required_ring'] for item in rows),
                other_copies_verified=False, physical_key_deletion_authorized=False)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--key-id', required=True)
    parser.add_argument('--snapshot', action='append', nargs=3, type=Path, required=True,
                        metavar=('INSTALLATION','BACKUP','ORIGINAL_KEYS'))
    args = parser.parse_args()
    try:
        pairs = [(Installation(root), backup, keys) for root, backup, keys in args.snapshot]
        print(json.dumps(dependencies(args.key_id, pairs)))
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        parser.error('incomplete backup inventory, review the installations and original keyrings')


if __name__ == '__main__':
    main()
