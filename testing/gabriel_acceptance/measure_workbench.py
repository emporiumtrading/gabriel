"""Measure generated-data loopback requests on a new disposable Docker installation."""
import argparse
import json
import math
import os
from pathlib import Path
import platform
import re
import secrets
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from testing.gabriel_identity.installation_journey import connect, request, verify_database_tls
from tooling.scripts.gabriel_install import Installation, external, prepare


def measure(directory, image, port, samples):
    # Only operate on a new installation. No existing tenant data or real accounts.
    os.umask(0o077)
    directory = external(directory)
    directory.mkdir(mode=0o700)
    root = directory / 'generated'
    prepare(root, port, image)
    app = Installation(root)
    password = secrets.token_urlsafe(32)
    try:
        app.start_db()
        app.check_network()
        app.operator('initialize', dict(organization='Generated timing lab', username='owner',
                                        password=password))
        cookie, csrf = connect(root, app, password)
        verify_database_tls(app)

        def get(path):
            status, body, _ = request(root, port, path, cookie=cookie)
            if status != 200:
                raise RuntimeError(f'Unexpected page status {status}')
            return body

        nonce = re.search(r'name="nonce" value="([A-Za-z0-9_-]+)"', get('/cases/new'))[1]
        status, _, headers = request(root, port, '/cases',
            dict(csrf=csrf, nonce=nonce, title='Generated benchmark'), cookie)
        if status != 303:
            raise RuntimeError('Case setup failed')
        case = re.match(r'^/cases/[a-f0-9-]{36}(?=/|$)', headers['Location'])[0]
        routes = dict(cases='/cases', operations='/operations', chat=case + '/gabriel',
                      pairing_page=case + '/connect-tab', activity=case + '/gabriel/activity',
                      activity_status=case + '/gabriel/activity/status')
        timings = {key: [] for key in routes}
        for path in routes.values():
            get(path)
        for _ in range(samples):
            for name, path in routes.items():
                # Stay below the existing shared 120-request/minute guard.
                # Exclude pacing from the measured HTTPS response time.
                time.sleep(0.6)
                start = time.perf_counter()
                get(path)
                timings[name].append(round(1000 * (time.perf_counter() - start), 2))
        summary = {key: dict(p50_ms=sorted(values)[math.ceil(samples * .50)-1],
                             p95_ms=sorted(values)[math.ceil(samples * .95)-1],
                             max_ms=max(values)) for key, values in timings.items()}
        ids = app.compose('ps', '--quiet').decode().split()
        if not ids:
            raise RuntimeError('No active services to measure')
        stats = subprocess.check_output(['docker', 'stats', '--no-stream', '--format',
            '{{.CPUPerc}} | {{.MemUsage}} | {{.BlockIO}}', *ids], text=True).splitlines()
        result = dict(image=image, host=platform.system(), architecture=platform.machine(),
                      disk_free_bytes=shutil.disk_usage(directory).free,
                      samples_per_route=samples, routes=summary,
                      container_cpu_memory_io_snapshot=stats,
                      scope='Generated single-user HTTPS response times including TLS. No browser rendering, real tab pairing or model calls.',
                      production_admitted=False)
        (directory / 'timing.json').write_text(json.dumps(result, indent=2)+'\n')
        return result
    finally:
        app.compose('--profile', 'operator', 'down', '--volumes', '--remove-orphans')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('new_directory', type=Path)
    parser.add_argument('image')
    parser.add_argument('--port', type=int, default=18449)
    parser.add_argument('--samples', type=int, default=20)
    args = parser.parse_args()
    if not 20 <= args.samples <= 100:
        parser.error('Use 20 to 100 samples per route')
    print(json.dumps(measure(args.new_directory, args.image, args.port, args.samples)))
