"""Exercise a generated, explicitly mapped event table in an offline browser."""
import json
from pathlib import Path
import subprocess
from uuid import uuid4

from browser import CDP, wait


def main():
    aliases = dict(actor_alias=str(uuid4()), asset_alias=str(uuid4()), origin_alias=str(uuid4()))
    expected = [dict(version='gabriel-auth-failure-v1', event_id=str(uuid4()),
                     event_time=f'2026-10-24T12:00:{i:02d}Z', kind='auth_failure', **aliases)
                for i in range(12)]
    headings = ''.join(f'<th>{key}</th>' for key in expected[0])
    rows = ''.join('<tr>' + ''.join(f'<td>{v}</td>' for v in row.values()) + '</tr>' for row in expected)
    fixture = Path('/tmp/console.html')
    fixture.write_text('<!doctype html><title>North observatory</title><h1>Activity</h1>'
                       '<a href="https://lab.example.invalid/events">History</a>'
                       '<a href="https://lab.example.invalid/settings">Settings</a>'
                       '<a href="https://other.example.invalid/events">Elsewhere</a>'
                       f'<table><thead><tr>{headings}</tr></thead><tbody>{rows}</tbody></table>')
    process = subprocess.Popen(['/usr/bin/chromium', '--headless=new', '--no-sandbox', '--no-first-run',
        '--disable-background-networking', '--disable-dev-shm-usage', '--remote-debugging-port=19222',
        '--user-data-dir=/tmp/generic-profile', '--proxy-server=http://127.0.0.1:9', 'about:blank'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    cdp = None
    try:
        cdp = CDP()
        target = cdp.send('Target.createTarget', {'url': fixture.as_uri()})['targetId']
        session = cdp.send('Target.attachToTarget', {'targetId': target, 'flatten': True})['sessionId']
        wait(lambda: cdp.evaluate(session, 'document.querySelectorAll("tbody tr").length') == 12)
        captured = cdp.evaluate(session, """(()=>{
            const visible = selector => [...document.querySelectorAll(selector)].filter(el=>el.getClientRects().length);
            const keys = visible('th').map(el=>el.innerText);
            return {snapshot:{title:document.title, headings:visible('h1').map(el=>el.innerText),
                    links:visible('a').map(el=>el.href), identification:'page-reported, unverified',
                    coverage:'partial; visible top-frame links only'},
                rows:visible('tbody tr').map(tr=>Object.fromEntries([...tr.cells].map((c,i)=>[keys[i],c.innerText])))};
        })()""")
        assert captured['rows'] == expected
        assert len(captured['snapshot']['links']) == 3
        captured.update(fixture='generated-auth-table-v1', status='PASS')
        Path('/output/browser.json').write_text(json.dumps(captured, sort_keys=True) + '\n')
    finally:
        if cdp:
            cdp.ws.close()
        process.terminate()
        process.wait(timeout=10)


if __name__ == '__main__':
    main()
