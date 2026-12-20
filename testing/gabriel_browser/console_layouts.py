"""Local synthetic console fixtures. Only structural digests leave the browser harness."""
from hashlib import sha256
import json

PAGES = ('alert_list', 'alert_detail', 'case_list', 'case_detail', 'event_view',
         'evidence_list', 'artifact_metadata')


def fixture(kind, variation):
    if kind not in PAGES:
        raise ValueError('unknown generated page')
    title = kind.replace('_', ' ').title()
    content = ('<table><tr><th>Generated</th><td>1</td></tr></table>' if kind.endswith('list')
               else '<article><h2>Generated record</h2></article>')
    return f"""<!doctype html><title>Generated</title><h1>{title}</h1>
        <nav><a href="/events">Events</a><a href="/cases">Cases</a></nav>
        <main>{content}<button type="button" disabled>Change</button>
        <input aria-label="Generated field" readonly>
        <section hidden><h2>Hidden</h2><a href="/hidden">Hidden</a></section>
        <form><a href="/excluded">Excluded</a></form><p>Count {variation}</p></main>"""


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


def exercise(instance, root):
    page = instance.new_page(offline=True)
    source = (root/'gabriel/browser_extension/navigator.js').read_text(encoding='utf-8')
    inspect = source[source.index('export function inspectConsole'):].replace('export ', '', 1)
    mutations = {
        'controls': "document.querySelector('input').type='password'",
        'visibility': "document.querySelector('button').hidden=true",
        'permissions': "document.querySelector('button').disabled=false",
        'headings': "document.querySelector('h1').textContent='Changed'",
        'navigation': "document.querySelector('nav').prepend(document.querySelector('nav a:last-child'))",
    }
    try:
        for kind in PAGES:
            page.set_content(fixture(kind, 1))
            observed = page.evaluate('(' + inspect + ')()')
            if 'Hidden' in observed['headings'] or observed['links'] != ['/events', '/cases']:
                raise RuntimeError('generated survey included an excluded link or heading')
            before = layout(page, kind)
            for key, mutate in mutations.items():
                page.set_content(fixture(kind, 2))
                if before != layout(page, kind):
                    raise RuntimeError('unrelated event count triggered drift')
                page.evaluate(mutate)
                after = layout(page, kind)
                if {k for k in before if before[k] != after[k]} != {key}:
                    raise RuntimeError('structural drift not isolated')
        return dict(pages=len(PAGES), changes=len(PAGES)*len(mutations))
    finally:
        page.close()
