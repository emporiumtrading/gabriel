#!/usr/bin/env python3
"""Prove a fresh Gabriel install is ready for a first simulated trial.

Uses generated data only. Does not contact telemetry, credentials stores or
external AI providers. Secrets stay in private files and are redacted from logs.
"""
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
from urllib.parse import urlencode
import http.client
import ssl

REPO = Path(__file__).resolve().parents[2]
INSTALL = REPO / 'tooling/scripts/gabriel_install.py'
MODELS = REPO / 'gabriel/security/approved-models.json'
SECRET_MARKERS = re.compile(r'(?:gwt1_|gb1_|gwu1_)[A-Za-z0-9_-]+')
CLIPBOARD_STUB = None


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def digest_bytes(data):
    return sha256(data).hexdigest()


def digest_file(path):
    return digest_bytes(Path(path).read_bytes())


def redact(text, secrets_to_hide):
    cleaned = text
    for value in sorted({item for item in secrets_to_hide if item}, key=len, reverse=True):
        cleaned = cleaned.replace(value, '[GENERATED SECRET REMOVED]')
    return SECRET_MARKERS.sub('[GENERATED TOKEN REMOVED]', cleaned)


def free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def installer_env():
    """Keep generated tickets off the clipboard and skip desktop browser launch."""
    env = os.environ.copy()
    global CLIPBOARD_STUB
    if CLIPBOARD_STUB is None:
        CLIPBOARD_STUB = Path(tempfile.mkdtemp(prefix='gabriel-readiness-bin-'))
        for name in ('xclip', 'xsel', 'wl-copy', 'pbcopy'):
            path = CLIPBOARD_STUB / name
            path.write_text('#!/bin/sh\nexit 0\n')
            path.chmod(0o700)
    env['PATH'] = str(CLIPBOARD_STUB) + os.pathsep + env.get('PATH', '')
    env['BROWSER'] = 'true'
    env.pop('DISPLAY', None)
    env.pop('WAYLAND_DISPLAY', None)
    return env


def run(command, *, env=None, timeout=600, hide=()):
    completed = subprocess.run(
        command, cwd=REPO, env=env, capture_output=True, timeout=timeout, check=False)
    stdout = completed.stdout.decode(errors='replace')
    stderr = completed.stderr.decode(errors='replace')
    if completed.returncode:
        raise SystemExit(
            f'command failed ({completed.returncode}): {command[0]} {command[1] if len(command) > 1 else ""}\n'
            f'{redact(stderr[-4000:], hide)}\n{redact(stdout[-2000:], hide)}')
    return stdout, stderr


def installer(command, directory, extra, hide):
    stdout, stderr = run(
        [sys.executable, str(INSTALL), command, str(directory), *extra],
        env=installer_env(), timeout=1800, hide=hide)
    return stdout, stderr


def load_knowledge():
    root = REPO / 'gabriel/knowledge'
    manifest = json.loads((root / 'manifest.json').read_text())
    require(manifest.get('offline_only') is True and manifest.get('downloads_at_runtime') is False,
            'knowledge manifest is not offline-only')
    for relative, meta in manifest['files'].items():
        path = root / relative
        require(path.is_file(), f'knowledge file missing: {relative}')
        require(digest_file(path) == meta['sha256'], f'knowledge hash mismatch: {relative}')
    return dict(files=len(manifest['files']), manifest_sha256=digest_file(root / 'manifest.json'))


def load_models():
    record = json.loads(MODELS.read_text())
    require(record.get('schema_version') == 1, 'unexpected approved model record')
    for group in ('deployed', 'approved_offline_routing'):
        require(isinstance(record.get(group), dict) and record[group], f'missing {group} models')
        for relative, meta in record[group].items():
            path = REPO / relative
            require(path.is_file(), f'approved model missing: {relative}')
            actual = digest_file(path)
            require(actual == meta['sha256'], f'approved model hash mismatch: {relative}')
    packaged = record['deployed'].get('gabriel/identity/candidate87.json')
    classroom = record['approved_offline_routing'].get('testing/gabriel_browser/candidate87.json')
    require(packaged and classroom and packaged['sha256'] == classroom['sha256'],
            'packaged routing model hash differs from the approved classroom copy')
    require((REPO / 'gabriel/identity/candidate87.json').read_bytes()
            == (REPO / 'testing/gabriel_browser/candidate87.json').read_bytes(),
            'packaged routing model bytes differ from the approved classroom copy')
    return record


def key_fingerprint(root):
    payload = []
    for folder in ('evidence', 'provider'):
        path = root / folder / 'keyring.json'
        require(path.is_file(), f'missing {folder} keyring')
        payload.append(digest_file(path))
    return digest_bytes(''.join(payload).encode())


def browser_ca(root):
    receipt = root / 'web-tls.json'
    if receipt.exists():
        value = json.loads(receipt.read_text())
        return root / value['directory'] / 'ca.pem'
    return root / 'tls' / 'ca.pem'


def request(root, port, path, fields=None, cookie=None):
    client = http.client.HTTPSConnection(
        'localhost', port, context=ssl.create_default_context(cafile=str(browser_ca(root))), timeout=15)
    headers = {'Origin': f'https://localhost:{port}'}
    if fields is not None:
        headers['Content-Type'] = 'application/x-www-form-urlencoded'
    if cookie:
        headers['Cookie'] = cookie
    try:
        client.request('POST' if fields is not None else 'GET', path,
                       body=urlencode(fields) if fields is not None else None, headers=headers)
        response = client.getresponse()
        return response.status, response.read().decode(), dict(response.getheaders())
    finally:
        client.close()


def claim_session(root, port, ticket, hide):
    code, html, _ = request(root, port, '/claim')
    require(code == 200, f'claim page unavailable: HTTP {code}')
    csrf = re.search(r'name="csrf" value="([A-Za-z0-9_-]+)"', html)
    require(csrf, 'claim form missing')
    code, _, headers = request(root, port, '/claim', dict(csrf=csrf.group(1), ticket=ticket))
    require(code == 303, f'claim rejected: HTTP {code}')
    cookie = headers['Set-Cookie'].split(';', 1)[0]
    hide.append(ticket)
    hide.append(cookie)
    return cookie, csrf.group(1)


def compose_python(root, hide, program, *args):
    sys.path.insert(0, str(REPO / 'tooling/scripts'))
    from gabriel_install import Installation
    app = Installation(root)
    try:
        raw = app.compose('run', '--rm', '--no-deps', '-T', '--entrypoint', 'python', 'operator', '-c', program, *args)
    except Exception as exc:
        detail = getattr(exc, 'stderr', b'') or getattr(exc, 'stdout', b'') or b''
        if isinstance(detail, bytes):
            detail = detail.decode(errors='replace')
        raise SystemExit('generated case command failed: ' + redact(str(detail)[-4000:], hide)) from None
    return redact(raw.decode(), hide)


def workbench_hash(root, hide, install_path):
    sys.path.insert(0, str(REPO / 'tooling/scripts'))
    from gabriel_install import Installation
    app = Installation(root)
    raw = app.compose(
        'exec', '-T', 'workbench', 'python', '-c',
        'from hashlib import sha256; from pathlib import Path; import sys; '
        'p=Path(sys.argv[1]); assert p.is_file(), "missing model artifact"; '
        'print(sha256(p.read_bytes()).hexdigest())',
        install_path)
    return redact(raw.decode(), hide).strip()


CASE_SCRIPT = r'''
import json, sys
from uuid import uuid4
from gabriel.identity.installation import active, service
from gabriel.identity.checkpoints import read_document
from gabriel.identity.evidence_ranking import rank, load
from gabriel.identity.route_learning import VERSION, examples, recommendation
from gabriel.identity.routing_model import ARTIFACT, require_production, route, route_roles
from gabriel.identity.specialist_contracts import ROLES

app = service()
token = read_document(active() / "human.json", private=True)["token"]
centroids = load()
assert set(centroids["roles"]) == set(ROLES)
pointer = require_production()
assert pointer["id"] == "candidate87"
assert str(ARTIFACT).endswith("/gabriel/identity/candidate87.json")
assert "testing" not in ARTIFACT.parts

target = app.create_case(token, "Generated readiness destination")
history = []
for n in range(5):
    prior = app.create_case(token, f"Generated routing history {n}")
    history.append(prior)
    for i, lead in enumerate(ROLES):
        recipient = ROLES[(i + 1) % len(ROLES)]
        raw = json.dumps([VERSION, lead, recipient])
        item = app.acquire(token, prior["id"], uuid4(), raw, "Generated routing fixture", approved=True)
        pref = app.propose_memory(token, prior["id"], item["id"], uuid4(), "preference", "organization",
                                  f"routing.readiness.{n}.{i}")
        app.review_memory(token, pref["id"], "approved", pref["source_digest"], acknowledged=True)

evidence = app.acquire(token, target["id"], uuid4(),
                       "Generated readiness investigation evidence.",
                       "generated readiness fixture", approved=True)
memory = app.propose_memory(token, target["id"], evidence["id"], uuid4(), "fact", "case", "generated.readiness")
app.review_memory(token, memory["id"], "approved", memory["source_digest"], acknowledged=True)
retrieved = app.retrieve_memory(token, target["id"])
assert any(str(item.metadata["id"]) == str(memory["id"]) for item in retrieved)
learned = examples(retrieved, target["id"])
assert len(learned) >= 4 * len(ROLES)
lead = ROLES[0]
choice = recommendation(learned, lead, [ROLES[2], ROLES[1]])
assert choice == ROLES[1]
ranked = rank("roles", [{"type": "alert", "data": {"category": "alert"}}], list(ROLES))
assert ranked and ranked[0] in ROLES
observations = [
    ("Report", "Generated readiness investigation found a missing telemetry collector."),
    ("Verification", "The generated fixture records an unverified coverage gap."),
]
model_lead, model_peer, model_detail = route((ranked[0], ranked[1]), observations)
assert model_lead in ROLES and model_peer in ROLES and model_detail["model"] == "candidate87"
ordered, packaged = route_roles(ranked, [
    {"type": "coverage", "data": {"state": "missing", "source": "generated collector"}},
    {"type": "alert", "data": {"category": "alert", "state": "open"}},
])
assert packaged["used"] is True and packaged["id"] == "candidate87"
assert packaged["sha256"] == pointer["sha256"]
assert ordered and ordered[0] in ROLES
print(json.dumps({
    "case_id": str(target["id"]),
    "evidence_id": str(evidence["id"]),
    "memory_id": str(memory["id"]),
    "retrieved_memory": len(retrieved),
    "routing_examples": len(learned),
    "routing_choice": choice,
    "ranked_role": ranked[0],
    "centroid_roles": len(centroids["roles"]),
    "production_routing_id": packaged["id"],
    "production_routing_sha256": packaged["sha256"],
    "production_routing_lead": model_lead,
    "production_routing_used": True,
}))
'''

RESTORE_SCRIPT = r'''
import json, sys
from gabriel.identity.installation import active, service
from gabriel.identity.checkpoints import read_document
from gabriel.identity.evidence_ranking import load
from gabriel.identity.routing_model import require_production
from gabriel.identity.specialist_contracts import ROLES

expected = json.loads(sys.argv[1])
app = service()
token = read_document(active() / "human.json", private=True)["token"]
centroids = load()
assert set(centroids["roles"]) == set(ROLES)
pointer = require_production()
assert pointer["id"] == "candidate87"
assert pointer["sha256"] == expected["production_routing_sha256"]
listed = app.list_memory(token, expected["case_id"])
assert listed["records"], "reviewed memory history missing after restore"
assert listed["records"][0]["status"] == "reset"
assert app.retrieve_memory(token, expected["case_id"]) == []
assert app.read_evidence(token, expected["evidence_id"]).reveal() == b"Generated readiness investigation evidence."
print(json.dumps({
    "memory_history": len(listed["records"]),
    "retrieval_reset": True,
    "evidence_readable": True,
    "centroid_roles": len(centroids["roles"]),
    "production_routing_id": pointer["id"],
    "production_routing_sha256": pointer["sha256"],
}))
'''


def parse_open(stdout, hide):
    payload = json.loads(stdout.strip().splitlines()[-1])
    require(payload.get('status') == 'ok', 'open did not succeed')
    ticket = payload['result']['ticket']
    hide.append(ticket)
    return payload['result']


def exercise_install(root, port, password_file, hide, models, report):
    installer('preflight', root, ['--port', str(port)], hide)
    installer('prepare', root, ['--port', str(port)], hide)
    installer('initialize', root, ['--organization', 'Generated readiness lab',
                                   '--username', 'owner', '--password-file', str(password_file)], hide)
    stdout, _ = installer('open', root, ['--password-file', str(password_file)], hide)
    opened = parse_open(stdout, hide)
    cookie, csrf = claim_session(root, port, opened['ticket'], hide)
    require(request(root, port, '/cases', cookie=cookie)[0] == 200, 'workbench cases page unavailable')

    deployed = {}
    for relative, meta in models['deployed'].items():
        actual = workbench_hash(root, hide, meta['install_path'])
        require(actual == meta['sha256'], f'running install model hash mismatch: {relative}')
        deployed[relative] = actual
    report['model_hashes_before'] = deployed

    sys.path.insert(0, str(REPO / 'tooling/scripts'))
    from gabriel_install import Installation
    toolkit = json.loads(Installation(root).compose(
        'exec', '-T', 'workbench', 'python', '-c',
        "import json; from gabriel.identity.investigation_tools import remote; print(json.dumps(remote('inspect_toolkit')))"))
    require(toolkit.get('status') == 'ready' and toolkit.get('packaged_tools_ready'),
            'investigation toolkit is not ready')
    case = json.loads(compose_python(root, hide, CASE_SCRIPT))
    report['generated_case'] = {k: case[k] for k in (
        'retrieved_memory', 'routing_examples', 'routing_choice', 'ranked_role',
        'centroid_roles', 'production_routing_id', 'production_routing_sha256',
        'production_routing_lead', 'production_routing_used')}
    report['generated_case']['toolkit_ready'] = True
    report['keys_before'] = key_fingerprint(root)
    return case, cookie, csrf


def restore_and_verify(original, restored, port, password_file, backup, hide, models, report, case):
    installer('backup', original, ['--backup', str(backup)], hide)
    installer('prepare', restored, ['--port', str(port)], hide)
    installer('verify-backup', restored, ['--backup', str(backup), '--keys-from', str(original)], hide)
    installer('restore', restored, ['--backup', str(backup), '--keys-from', str(original)], hide)
    stdout, _ = installer('open', restored, ['--password-file', str(password_file)], hide)
    opened = parse_open(stdout, hide)
    cookie, _ = claim_session(restored, port, opened['ticket'], hide)
    require(request(restored, port, '/cases', cookie=cookie)[0] == 200, 'restored workbench unavailable')

    deployed = {}
    for relative, meta in models['deployed'].items():
        actual = workbench_hash(restored, hide, meta['install_path'])
        require(actual == meta['sha256'], f'restored install model hash mismatch: {relative}')
        deployed[relative] = actual
    report['model_hashes_after'] = deployed
    report['keys_after'] = key_fingerprint(original)
    restored_keys = key_fingerprint(restored)
    require(report['keys_before'] == report['keys_after'] == restored_keys,
            'installation keys did not survive restore')
    restored_case = json.loads(compose_python(restored, hide, RESTORE_SCRIPT, json.dumps(case)))
    report['restore'] = restored_case
    report['keys_survived'] = True
    require(report['model_hashes_before'] == report['model_hashes_after'],
            'restore changed a packaged model hash')
    require(restored_case.get('production_routing_sha256')
            == case.get('production_routing_sha256')
            == report['model_hashes_before'].get('gabriel/identity/candidate87.json'),
            'restore swapped the production routing model')


def cleanup(root):
    if not (root / 'installation.json').exists():
        return
    sys.path.insert(0, str(REPO / 'tooling/scripts'))
    from gabriel_install import Installation
    try:
        Installation(root).compose('--profile', 'operator', 'down', '--volumes', '--remove-orphans')
    except Exception:
        pass


def main():
    os.umask(0o077)
    models = load_models()
    knowledge = load_knowledge()
    # The installer rejects any path whose absolute form differs from resolve(),
    # including macOS temp roots such as /var -> /private/var.
    work = Path(tempfile.mkdtemp(prefix='gabriel-readiness-')).resolve()
    password = secrets.token_urlsafe(24)
    password_file = work / 'owner.password'
    password_file.write_text(password + '\n')
    password_file.chmod(0o600)
    hide = [password]
    original = work / 'original'
    restored = work / 'restored'
    backup = work / 'backup'
    report_env = os.environ.get('GABRIEL_READINESS_REPORT')
    report_dir = Path(report_env).resolve() if report_env else Path(
        tempfile.mkdtemp(prefix='gabriel-readiness-report-')).resolve()
    report_dir.mkdir(mode=0o700, exist_ok=True)
    report = dict(
        schema_version=1,
        generated_data_only=True,
        external_ai_providers=False,
        production_admitted=False,
        approved_offline_routing={
            relative: meta['sha256'] for relative, meta in models['approved_offline_routing'].items()
        },
        knowledge=knowledge,
    )
    original_port = free_port()
    restored_port = free_port()
    try:
        case, _, _ = exercise_install(original, original_port, password_file, hide, models, report)
        restore_and_verify(original, restored, restored_port, password_file, backup, hide, models, report, case)
        report['status'] = 'ready'
        report['native_macos_acceptance'] = False
        (report_dir / 'readiness.json').write_text(json.dumps(report, indent=2, sort_keys=True) + '\n')
        print(json.dumps(dict(status='ready', report=str(report_dir / 'readiness.json'),
                              production_admitted=False), sort_keys=True))
        return 0
    finally:
        cleanup(original)
        cleanup(restored)
        if CLIPBOARD_STUB is not None:
            shutil.rmtree(CLIPBOARD_STUB, ignore_errors=True)
        if os.environ.get('GABRIEL_READINESS_KEEP') != '1':
            shutil.rmtree(work, ignore_errors=True)


if __name__ == '__main__':
    raise SystemExit(main())
