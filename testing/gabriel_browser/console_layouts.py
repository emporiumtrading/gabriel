"""Local synthetic console fixtures. Generated surveys are passed only to the isolated production classifier."""
from hashlib import sha256
import json

# Every screen uses different landmarks and content semantics. The last two
# deliberately lack a single recognizable page family.
PAGES = {
    'alert_list': ('<h1>Alerts</h1><table><tr><th>Priority</th><td>Low</td></tr></table>', 'tentative'),
    'alert_detail': ('<article><h1>Detection</h1><dl><dt>Owner</dt><dd>Team</dd></dl></article>', 'tentative'),
    'case_list': ('<h2>Cases</h2><ul><li>Generated</li><li>Assigned</li></ul>', 'tentative'),
    'case_detail': ('<section><div role="heading" aria-level="2">Incident</div><p>Pending</p></section>', 'tentative'),
    'event_view': ('<h1>Audit</h1><ol><li><time>08:00</time> Generated</li></ol>', 'tentative'),
    'evidence_list': ('<h1>Evidence</h1><div role="list"><span role="listitem">Generated</span></div>', 'tentative'),
    'artifact_metadata': ('<h1>Artifacts</h1><details open><summary>Metadata</summary>Sample</details>', 'tentative'),
    'unrecognized': ('<aside><h1>Résumé</h1><p>Workspace</p></aside>', 'unknown'),
    'ambiguous': ('<div><h1>Alerts</h1><section><h2>Cases</h2></section></div>', 'ambiguous'),
}
ORIGIN = 'https://console.example.org'


def fixture(kind, variation):
    return f"""<!doctype html><title>Generated</title>
        <nav><a href="/events">Events</a><a href="/cases">Cases</a></nav>
        <main>{PAGES[kind][0]}<button type="button" disabled>Change</button>
        <input aria-label="Generated field" readonly>
        <section hidden><h2>Hidden</h2><a href="/hidden">Hidden</a></section>
        <form><a href="/excluded">Excluded</a></form><p>Count {variation}</p>
        <a href="/delete">Remove</a><a href="/login">Login</a>
        <a href="https://other.example.org/events">Elsewhere</a>
        <a href="/download" download>Export</a></main>"""


def layout(page, kind):
    shapes = page.evaluate("""() => {
        const list = selector => Array.from(document.querySelectorAll(selector));
        const controls = list('button, input, select, textarea, [role=button]');
        const links = list('a[href]');
        return {
            controls:controls.map(e=>[e.tagName,e.type,e.getAttribute('role')]),
            visibility:[...controls,...links].map(e=>e.checkVisibility({checkOpacity:true,checkVisibilityCSS:true})),
            permissions:controls.map(e=>[e.matches(':disabled'),e.readOnly||false,e.getAttribute('aria-disabled')]),
            headings:list('h1,h2,h3,[role=heading]').map(e=>[e.tagName,e.textContent]),
            navigation:links.map(e=>[e.getAttribute('href'),e.hasAttribute('download'),e.target])
        };
    }""")
    def digest(value):
        return sha256(json.dumps(value, sort_keys=True, separators=(',', ':')).encode()).hexdigest()
    return dict(page=kind, format='console-layout-v1', **{k:digest(v) for k,v in shapes.items()})


def detector(root):
    """Use shipped JS and replace only the privileged browser bridge in this offline lab."""
    source = (root/'gabriel/browser_extension/navigator.js').read_text(encoding='utf-8')
    channel = (root/'gabriel/browser_extension/channel.js').read_text(encoding='utf-8')
    survey = source[source.index('export function approvedURL'):].replace('export function ', 'function ')
    checked = channel[channel.index('async function checkedLayout'):channel.index('function gatewayURL')]
    # Run the shipped discovery block in ordinary survey mode, including its URL
    # filters, ordering, de-duplication and queue bound.
    limit_start = channel.index('const viewLimit=')
    limit = channel[limit_start:channel.index(';', limit_start) + 1]
    start = channel.index('const views=session.local_investigation')
    queue = channel[start:channel.index('processed++;', start)]
    return """async previous => {
        const selected = {tab_id: 1, document_id: 'generated', page_url: location.href};
        const chrome = {scripting:{executeScript:async ({func})=>[
            {frameId:0, documentId:selected.document_id, result:func()}]}};
        """ + survey + checked + """
        try {
            const {survey, signature} = await checkedLayout(selected, previous);
            const queue = [];
            const session = {local_investigation: false};
            const receipt = null;
            const discovery = true;
            const schedule = {};
            """ + limit + queue + """
            return {signature, survey, queue};
        } catch(error) {
            if (error.message.startsWith('Console layout changed')) return {stopped:true};
            throw error;
        }
    }"""


FAMILIES = {
    'alert_list': ['alert_list'], 'alert_detail': ['alert_list'],
    'case_list': ['case_list'], 'case_detail': ['case_list'],
    'event_view': ['event_view'], 'evidence_list': ['evidence_list'],
    'artifact_metadata': ['evidence_list'], 'unrecognized': [],
    'ambiguous': ['alert_list', 'case_list'],
}


def exercise(instance, root, receipts=None):
    page = instance.new_page(offline=True)
    page.route('**/*', lambda route: route.fulfill(body='<!doctype html>', content_type='text/html')
               if route.request.url == ORIGIN+'/home' else route.abort())
    page.goto(ORIGIN+'/home')
    inspect = detector(root)
    mutations = {
        'controls': "document.querySelector('input').type='password'",
        'visibility': "document.querySelector('button').hidden=true",
        'permissions': "document.querySelector('button').disabled=false",
        'headings': "document.querySelector('h1,h2,[role=heading]').textContent='Changed'",
        'navigation': "document.querySelector('nav a').href='/evidence'",
    }
    try:
        # Keep ordinary discovery bounded even when the page has more views.
        links = [f'/events/{i}' for i in range(24)]
        page.set_content('<nav>' + ' '.join(
            f'<a href="{path}">{i}</a>' for i, path in enumerate(links)
        ) + '</nav>')
        bounded = page.evaluate(inspect, None)
        urls = [ORIGIN + path for path in links]
        if bounded['survey']['links'] != urls or bounded['queue'] != urls[:20]:
            raise RuntimeError('ordinary discovery must retain the first 20 of 24 visible links')
        for kind in PAGES:
            page.set_content(fixture(kind, 1))
            result = page.evaluate(inspect, None)
            approved = [ORIGIN+'/events', ORIGIN+'/cases']
            if 'Hidden' in result['survey']['headings'] or result['queue'] != approved:
                raise RuntimeError('unexpected generated navigation candidates')
            if receipts is not None:
                receipts.append(dict(expected=PAGES[kind][1], snapshot=result['survey'], queue=approved,
                                     families=FAMILIES[kind]))
            before = layout(page, kind)
            for key, mutate in mutations.items():
                page.set_content(fixture(kind, 2))
                if before != layout(page, kind):
                    raise RuntimeError('unrelated event count triggered drift')
                page.evaluate(mutate)
                after = layout(page, kind)
                if {k for k in before if before[k] != after[k]} != {key}:
                    raise RuntimeError('structural drift not isolated')
                observed = page.evaluate(inspect, result['signature'])
                # The shipped live detector covers headings and link destinations.
                # Other controls are checked by the separate signed offline comparator.
                if bool(observed.get('stopped')) != (key in {'headings', 'navigation'}):
                    raise RuntimeError('unexpected extension layout decision')
                if not observed.get('stopped') and observed['queue'] != approved:
                    raise RuntimeError('control change broadened navigation')
                if receipts is not None:
                    fresh = page.evaluate(inspect, None)
                    candidates = [ORIGIN+'/evidence', ORIGIN+'/cases'] if key == 'navigation' else approved
                    families = FAMILIES[kind][1:] if key == 'headings' else FAMILIES[kind]
                    expected = ('tentative' if families else 'unknown') if key == 'headings' else PAGES[kind][1]
                    if fresh['queue'] != candidates:
                        raise RuntimeError('unexpected fresh navigation candidates')
                    receipts.append(dict(expected=expected, snapshot=fresh['survey'], queue=candidates,
                                         families=families))
        return dict(pages=len(PAGES), changes=len(PAGES)*len(mutations))
    finally:
        page.close()


CLASSIFY = """
import json, sys
from uuid import uuid4
from gabriel.identity.console_orientation import orient
for i, row in enumerate(json.load(sys.stdin)):
    result = orient(row['snapshot'], case_id=str(uuid4()), evidence_id=str(uuid4()),
                    evidence_digest='a'*64, source_url='https://console.example.org/home')
    if (result['identification'] != row['expected']
            or result['reported_page_candidates'] != row['families']
            or result['read_only_candidates'] != row['queue']
            or any(result[key] is not False for key in ('navigation_granted','navigation_performed',
                'cross_origin_navigation_allowed','external_actions_authorized','threat_detection_qualified'))):
        raise RuntimeError(f'Unexpected generated orientation at index {i}')
"""


if __name__ == '__main__':
    from pathlib import Path
    from playwright.sync_api import sync_playwright
    import subprocess
    import sys

    browser, image = sys.argv[1:]
    receipts = []
    with sync_playwright() as driver:
        instance = driver.chromium.launch(executable_path=browser, chromium_sandbox=True,
                                          args=['--disable-background-networking'])
        try:
            counts = exercise(instance, Path(__file__).resolve().parents[2], receipts)
        finally:
            instance.close()
    if len(receipts) != counts['pages'] + counts['changes']:
        raise RuntimeError('incomplete generated survey set')
    subprocess.run(['docker', 'run', '--rm', '-i', '--network', 'none', '--read-only', '--cap-drop', 'ALL',
                    '--security-opt', 'no-new-privileges', '--entrypoint', 'python', image, '-c', CLASSIFY],
                   input=json.dumps(receipts), text=True, check=True)
    print(json.dumps(dict(counts, classified=len(receipts))))
