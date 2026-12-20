"""Measure generated-data loopback requests on a new disposable Docker installation."""
import argparse
from concurrent.futures import ThreadPoolExecutor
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


def check_sessions(root, port, owner_cookie, organization, browsers):
    """Use two live credentials, including colliding reads and one selective logout."""
    def csrf(html):
        return re.search(r'name="csrf" value="([A-Za-z0-9_-]+)"', html)[1]

    secret = secrets.token_urlsafe(32)
    owner_page = request(root, port, '/members', cookie=owner_cookie)[1]
    if request(root, port, '/members/create',
               dict(csrf=csrf(owner_page), username='bench-analyst', password=secret, role='analyst'),
               owner_cookie)[0] != 303:
        raise RuntimeError('analyst provisioning failed')
    login = request(root, port, '/login')[1]
    code, _, headers = request(root, port, '/login', dict(csrf=csrf(login), organization_id=organization,
                                                         username='bench-analyst', password=secret))
    if code != 303:
        raise RuntimeError('generated login failed')
    analyst = headers['Set-Cookie'].split(';', 1)[0]
    verified = []
    for browser in browsers:
        from testing.gabriel_acceptance.page_checks import concurrent_access
        verified.append(concurrent_access(browser, port, owner_cookie, analyst,
                        lambda path, token: request(root, port, path, cookie=token)))
    with ThreadPoolExecutor(max_workers=2) as pool:
        def both(path):
            return list(pool.map(lambda cookie: request(root, port, path, cookie=cookie), (owner_cookie, analyst)))

        pages = both('/cases')
        if [r[0] for r in pages] != [200, 200] or csrf(pages[0][1]) == csrf(pages[1][1]):
            raise RuntimeError('session scope failed')
        if [r[0] for r in both('/members')] != [200, 403]:
            raise RuntimeError('role scope failed')
        if request(root, port, '/disconnect', dict(csrf=csrf(pages[1][1])), analyst)[0] != 200:
            raise RuntimeError('disconnect failed')
        if [r[0] for r in both('/cases')] != [200, 403]:
            raise RuntimeError('revocation scope failed')
    return dict(sessions=2, browsers=verified, role_scope=True, selective_logout=True)


def measure(directory, image, port, samples, concurrency=1, browsers=()):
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
        owner = app.operator('initialize', dict(organization='Generated timing lab', username='owner',
                                        password=password))
        cookie, csrf = connect(root, app, password)
        verify_database_tls(app)
        sessions = check_sessions(root, port, cookie, owner["organization_id"], browsers)

        def get(path):
            status, body, _ = request(root, port, path, cookie=cookie)
            if status != 200:
                raise RuntimeError(f'Unexpected page status {status} on {path}')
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
        pages = {name: get(path) for name, path in routes.items() if name != 'activity_status'}
        get(routes['activity_status'])
        if browsers:
            for path in ('sources', 'spending', 'reviews', 'cases/new', 'audit', 'personal-providers',
                         'mcp', 'providers', 'members', 'members/sessions', 'console-compatibility',
                         'environment', 'data-governance', 'escalations', 'operations/report/7'):
                pages[path] = get('/' + path)
            pages['case'] = get(case)
        accessibility = []
        for browser in browsers:
            from testing.gabriel_acceptance.page_checks import inspect_pages
            checks = inspect_pages(browser, pages)
            accessibility.append(dict(browser=browser.name, checks=checks))
        if accessibility:
            (directory/'accessibility.json').write_text(json.dumps(accessibility, indent=2))

        if any(row['failed'] for item in accessibility for row in item['checks']):
            raise RuntimeError('Page checks failed. See accessibility.json')

        def timed(path):
            start = time.perf_counter()
            get(path)
            return round(1000 * (time.perf_counter() - start), 2)

        # Pace batches below the shared limit, including warmup and case creation.
        start = time.monotonic()
        names = list(routes)
        with ThreadPoolExecutor(max_workers=concurrency) as pool:
            for index in range(samples):
                order = names[index % len(names):] + names[:index % len(names)]
                for offset in range(0, len(names), concurrency):
                    batch = order[offset:offset+concurrency]
                    time.sleep(0.85*len(batch))
                    for name, elapsed in zip(batch, pool.map(timed, [routes[n] for n in batch])):
                        timings[name].append(elapsed)
        duration = time.monotonic() - start
        summary = {key: dict(p50_ms=sorted(values)[math.ceil(samples * .50)-1],
                             p95_ms=sorted(values)[math.ceil(samples * .95)-1],
                             max_ms=max(values)) for key, values in timings.items()}
        ids = app.compose('ps', '--quiet').decode().split()
        if not ids:
            raise RuntimeError('No active services to measure')
        stats = subprocess.check_output(['docker', 'stats', '--no-stream', '--format',
            '{{.CPUPerc}} | {{.MemUsage}} | {{.BlockIO}}', *ids], text=True).splitlines()
        result = dict(session_isolation=sessions, image=image, host=platform.system(), architecture=platform.machine(),
                      disk_free_bytes=shutil.disk_usage(directory).free,
                      samples_per_route=samples, routes=summary, concurrency=concurrency,
                      elapsed_seconds=round(duration,2), accessibility=accessibility,
                      container_cpu_memory_io_snapshot=stats,
                      scope='Generated single-user HTTPS response times including TLS. Optional offline rendering. No real tab pairing or model calls.',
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
    parser.add_argument('--concurrency', type=int, choices=[1,2,3,6], default=1)
    parser.add_argument('--browser', type=Path, action='append', default=[])
    args = parser.parse_args()
    if not 20 <= args.samples <= 100:
        parser.error('Use 20 to 100 samples per route')
    print(json.dumps(measure(args.new_directory, args.image, args.port, args.samples, args.concurrency, args.browser)))
