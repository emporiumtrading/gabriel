"""Reconcile committed PRD references with the static inputs to the candidate images."""
import argparse
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import re
import shlex

from gabriel_inventory import git


DOCS = 'docs/readmes/'
REGISTER = DOCS + 'GABRIEL_IMPLEMENTATION_REVIEW.md'
PACKAGER = 'tooling/scripts/gabriel_extension_package.py'
ARCHIVER = 'tooling/scripts/gabriel_report_archive.py'
SCRIPT_TARGETS = {
    PACKAGER: ('gabriel/identity/Dockerfile', 'extension-package', './'),
    ARCHIVER: ('gabriel/identity/Dockerfile', 'runtime', '/app/gabriel/identity/report_archive.py'),
}
# Only these named stages feed the local candidate. Test images and probes are separate.
STAGES = {
    'gabriel/Dockerfile': {'runtime', 'production'},
    'gabriel/identity/Dockerfile': {'extension-package', 'runtime', 'checkpoint-signer', 'production'},
    'gabriel/hermes/Dockerfile': {'upstream', 'sqlite-build', 'final'},
}
DEPLOYMENT = {
    'compose.gabriel.yml', 'compose.gabriel-installation.yml',
    'compose.gabriel-installation-db-tls.yml', 'gabriel.sh', 'tooling/scripts/gabriel_install.py',
}
OUTSIDE_CANDIDATE = (
    'gabriel/identity/wazuh_reader.py', 'gabriel/model_lab/', 'gabriel/model_validation/',
    'gabriel/provider_probe/', 'gabriel/identity/model_lab.py', 'gabriel/identity/provider_probe.py',
    'gabriel/identity/model_validation.py',
)


def require(condition, message):
    if not condition:
        raise ValueError(message)


def tracked(root, ref):
    commit = git(root, 'rev-parse', '--verify', '--end-of-options', ref+'^{commit}').decode().strip()
    records = {}
    for entry in git(root, 'ls-tree', '-rz', '--full-tree', commit).split(b'\0'):
        if not entry:
            continue
        meta, path = entry.split(b'\t', 1)
        mode, kind, oid = meta.decode().split()
        records[path.decode('utf-8', 'surrogateescape')] = dict(mode=mode, kind=kind, object_id=oid)
    return commit, records


def requirements(read, files):
    expected = {}
    for source, prefix, first, last in (
            ('PRD_GABRIEL_DEFENDER.md', 'GAB', 1, 40),
            ('GABRIEL_PILOT_DECISIONS.md', 'GAB', 41, 46),
            ('GABRIEL_WORKBENCH_PRD.md', 'WB', 1, 22)):
        codes = re.findall(r'^\| ((?:GAB|WB)-\d{3}) \|', read(DOCS+source), re.MULTILINE)
        require(set(codes) == {f'{prefix}-{n:03d}' for n in range(first, last+1)}, 'PRD register changed')
        expected.update({code: DOCS+source for code in codes})
    ledger = {}
    for line in read(REGISTER).splitlines():
        if not line.startswith(('| WB-', '| GAB-')):
            continue
        code, scope, workflow, links, boundary = [part.strip() for part in line.strip('|').split('|')]
        require(code in expected and code not in ledger, 'unknown or repeated requirement '+code)
        require(scope in {'Local', 'Limited', 'Deferred'} and workflow and boundary, 'incomplete review '+code)
        references = []
        for link in links.split(' · '):
            match = re.fullmatch(r'\[([^]]+)\]\(\.\./\.\./([A-Za-z0-9_./-]+)\)', link)
            require(match and match[2] in files and match[1] == Path(match[2]).name
                    and files[match[2]]['mode'] in ('100644', '100755'), 'invalid reference '+code)
            references.append(match[2])
        ledger[code] = dict(scope=scope, source=expected[code], workflow=workflow, references=references,
                            remaining_checks=boundary)
    require(set(ledger) == set(expected), 'missing requirement review')
    return ledger


# COPY accepts permission and ownership flags before the source operands. Those
# flags are not local inputs; treating `--chmod=0644` as a path fails the review.
COPY_VALUE_FLAGS = {'--from', '--chown', '--chmod', '--exclude'}
COPY_SWITCH_FLAGS = {'--link', '--parents', '--keep-git-dir'}


def copy_operands(parts):
    """Split COPY flags from source operands. The last operand is the destination."""
    flags = {}
    operands = []
    index = 0
    while index < len(parts):
        token = parts[index]
        if token.startswith('--'):
            if '=' in token:
                name, value = token.split('=', 1)
                require(name in COPY_VALUE_FLAGS and value, 'unreviewed COPY flag')
                flags[name] = value
                index += 1
                continue
            if token in COPY_SWITCH_FLAGS:
                flags[token] = True
                index += 1
                continue
            require(token in COPY_VALUE_FLAGS and index + 1 < len(parts), 'unreviewed COPY flag')
            flags[token] = parts[index + 1]
            index += 2
            continue
        operands.append(token)
        index += 1
    require(len(operands) >= 2, 'missing COPY input')
    return flags, operands[:-1]


def stage_inputs(path, text, files):
    """Support only the literal stage and COPY forms present in the reviewed Dockerfiles."""
    seen = set()
    stage = None
    selected = defaultdict(set)
    for line in re.sub(r'\\\n', ' ', text).splitlines():
        line = line.strip()
        if not line or line.startswith('#'):
            continue
        command, *rest = line.split(maxsplit=1)
        command = command.upper()
        if command == 'FROM':
            parts = rest[0].split()
            require(len(parts) == 1 or len(parts) == 3 and parts[1].upper() == 'AS', 'unsupported stage')
            stage = parts[2] if len(parts) == 3 else 'final'
            require(stage not in seen, 'duplicate stage')
            if stage in STAGES[path] and parts[0] in seen:
                require(parts[0] in STAGES[path], 'unreviewed stage dependency')
            seen.add(stage)
            continue
        if stage not in STAGES[path]:
            continue
        require(command not in {'ADD', 'ONBUILD'} and '--mount=' not in line, 'unreviewed build input')
        if command != 'COPY':
            continue
        parts = shlex.split(rest[0])
        flags, inputs = copy_operands(parts)
        require(inputs, 'missing COPY input')
        origin = flags.get('--from')
        if origin is not None:
            require(origin in STAGES[path] and origin in seen and origin != stage, 'unreviewed COPY stage')
            continue
        for name in inputs:
            require((name.startswith('gabriel/') or (len(inputs) == 1 and
                     SCRIPT_TARGETS.get(name) == (path, stage, parts[-1])))
                    and '..' not in name.split('/') and not name.startswith(OUTSIDE_CANDIDATE),
                    'unreviewed local input')
            paths = [p for p in files if p.startswith(name)] if name.endswith('/') else [name]
            require(paths, 'empty input directory')
            for item in paths:
                require(item in files and files[item]['mode'] in ('100644', '100755')
                        and not item.startswith(OUTSIDE_CANDIDATE), 'nonregular or excluded candidate source')
                selected[item].add(path+'#'+stage)
    require(STAGES[path] <= seen, 'reviewed build stage missing')
    return selected


def review(root, ref):
    commit, files = tracked(root, ref)

    def read(path):
        require(files[path]['mode'] in ('100644', '100755'), 'expected a regular tracked file')
        return git(root, 'cat-file', 'blob', files[path]['object_id']).decode()

    ledger = requirements(read, files)
    uses = defaultdict(set)
    for path in STAGES:
        for item, stages in stage_inputs(path, read(path), files).items():
            uses[item].update(stages)
    require(DEPLOYMENT <= files.keys() and SCRIPT_TARGETS.keys() <= uses.keys(), 'candidate deployment inputs missing')
    for path, record in files.items():
        if path in uses:
            record.update(disposition='retain', basis='selected COPY', stages=sorted(uses[path]))
        elif path in STAGES or path in DEPLOYMENT:
            record.update(disposition='retain', basis='build or installation definition')
        else:
            record.update(disposition='isolate', basis='outside selected image inputs')
    encoded = json.dumps(files, sort_keys=True, separators=(',', ':')).encode()
    return dict(schema_version=1, source_commit=commit, review_status='STATIC_INPUTS_ONLY',
                source_inventory_sha256=sha256(encoded).hexdigest(),
                scope_counts=dict(Counter(row['scope'] for row in ledger.values())),
                file_counts=dict(Counter(item['disposition'] for item in files.values())),
                production_admitted=False, external_actions_enabled=False,
                requirements=ledger, files=files,
                limitations=['Disposition applies to tracked build inputs only.',
                             'Review rendered services, dependencies, runtime mounts and dynamic behavior separately.',
                             'A source reference is not an acceptance result.'])


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--ref', default='HEAD')
    result = review(Path(__file__).resolve().parents[2], parser.parse_args().ref)
    print(json.dumps(result, sort_keys=True))
