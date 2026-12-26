"""Inspect generated workbench HTML in an offline, temporary Chromium profile."""
from itertools import product
from playwright.sync_api import sync_playwright


WIDTHS = (390, 768, 1280)
MOTIONS = ('reduce', 'no-preference')


def inspect_pages(browser, pages, *, motions=('reduce',)):
    results = []
    with sync_playwright() as driver:
        instance = driver.chromium.launch(executable_path=str(browser), chromium_sandbox=True,
                                          headless=True, args=['--disable-background-networking'])
        try:
            for width, motion in product(WIDTHS, motions):
                for name, html in pages.items():
                    page = instance.new_page(offline=True, reduced_motion=motion,
                                             viewport=dict(width=width, height=900))
                    try:
                        page.evaluate("performance.mark('before-render')")
                        page.set_content(html)
                        render_ms = page.evaluate('''() => new Promise(resolve => requestAnimationFrame(() =>
                            requestAnimationFrame(() => resolve(performance.measure('render','before-render').duration))))''')
                        session = page.context.new_cdp_session(page)
                        checks = {'motion': page.evaluate("matchMedia('(prefers-reduced-motion: reduce)').matches") == (motion == 'reduce')}
                        for state in ('initial', 'expanded'):
                            if state == 'expanded':
                                page.evaluate("document.querySelectorAll('details').forEach(el=>el.open=true)")
                            nodes = session.send('Accessibility.getFullAXTree')['nodes']
                            controls = [node for node in nodes if not node['ignored'] and
                                        node['role']['value'] in {'button', 'link', 'textbox', 'combobox',
                                            'checkbox', 'radio', 'spinbutton', 'DisclosureTriangle', 'searchbox'}]
                            checks[state+'_names'] = bool(controls) and all(
                                node.get('name', {}).get('value', '').strip() for node in controls)
                            checks[state+'_width'] = page.evaluate('document.documentElement.scrollWidth<=innerWidth')
                        checks.update(page.evaluate("""() => {
                            const all = selector => [...document.querySelectorAll(selector)];
                            const ids = all('[id]').map(el=>el.id);
                            const controls = all('button, input:not([type=hidden]), textarea, select, a[href]')
                                .filter(el=>el.getClientRects().length);
                            // Measure actual computed non-text input boundary and safety action
                            // contrast, not just design token declarations.
                            const luminance = color => {
                                const parts = color.match(/[0-9.]+/g).map(Number);
                                if (parts.length<3 || (parts.length===4 && parts[3]!==1)) return NaN;
                                const rgb = parts.slice(0,3).map(v=>v/255)
                                    .map(v=>v<=0.04045?v/12.92:Math.pow((v+0.055)/1.055,2.4));
                                return rgb[0]*0.2126+rgb[1]*0.7152+rgb[2]*0.0722;
                            };
                            const ratio = (a,b) => {
                                const x=luminance(a), y=luminance(b);
                                return (Math.max(x,y)+0.05)/(Math.min(x,y)+0.05);
                            };
                            const fields = all('main input:not([type=hidden]):not([type=checkbox]):not([type=radio]):not([type=range]):not([type=color]):not([type=button]):not([type=submit]):not([type=reset]),main select,main textarea')
                                .filter(el=>!el.disabled && el.getClientRects().length);
                            const stops = all('form[action$="/connect-tab/stop"] button')
                                .filter(el=>!el.disabled && el.getClientRects().length);
                            const caseTabs = all('nav[aria-label="Gabriel case tabs"] a')
                                .filter(el=>el.getClientRects().length);
                            return {
                                editable_field_boundary: fields.every(el=>{
                                    const cs=getComputedStyle(el);
                                    return parseFloat(cs.borderTopWidth)>0 &&
                                        ratio(cs.borderTopColor,cs.backgroundColor)>=3;
                                }),
                                connection_stop_accessible: stops.every(el=>{
                                    const cs=getComputedStyle(el);
                                    return ratio(cs.color,cs.backgroundColor)>=4.5 &&
                                        el.getBoundingClientRect().height>=44;
                                }),
                                case_tabs_contained: caseTabs.every(el=>{
                                    const r=el.getBoundingClientRect();
                                    return r.left>=-1 && r.right<=innerWidth+1;
                                }),
                                landmarks: !!document.documentElement.lang && !!document.title &&
                                    all('main#main').length===1 && all('main h1').length===1,
                                unique_ids: new Set(ids).size === ids.length,
                                layout: document.documentElement.scrollWidth<=innerWidth &&
                                    controls.filter(el=>el.closest('main') && el.tagName!=='A').every(el=>{
                                        const rect = el.getBoundingClientRect();
                                        return rect.left>=0 && rect.right<=innerWidth;
                                    }),
                                tab_order: !all('[tabindex]').some(el=>el.tabIndex>0)
                            };
                        }"""))
                        page.evaluate("performance.mark('before-skip')")
                        page.keyboard.press('Tab')
                        checks['skip'] = page.evaluate("""() => document.activeElement.matches('a[href="#main"]') &&
                            getComputedStyle(document.activeElement).outlineStyle!=='none'""")
                        page.keyboard.press('Enter')
                        checks['destination'] = page.evaluate("location.hash === '#main' && document.activeElement === document.querySelector('main')")
                        skip_ms = page.evaluate('''() => new Promise(resolve => requestAnimationFrame(() =>
                            requestAnimationFrame(() => resolve(performance.measure('skip','before-skip').duration))))''')
                        results.append(dict(route=name, width=width, motion=motion, render_ms=round(render_ms,2),
                                            keyboard_skip_ms=round(skip_ms,2), failed=[k for k,v in checks.items() if not v]))
                    finally:
                        page.close()
        finally:
            instance.close()
    return results


def concurrent_access(browser, port, owner, analyst, get):
    """Keep generated credentials in separate, offline browser contexts.

    Forward only the two expected GETs through the existing lab CA verifier.
    Never install a root certificate or bypass certificate validation.
    """
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    origin = 'https://localhost:' + str(port)
    start = Barrier(2, timeout=30)

    def visit(cookie):
        with sync_playwright() as driver:
            instance = driver.chromium.launch(executable_path=str(browser), headless=True,
                                              chromium_sandbox=True, args=['--disable-background-networking'])
            try:
                context = instance.new_context(offline=True, service_workers='block')
                key, value = cookie.split('=', 1)
                context.add_cookies([dict(name=key, value=value, url=origin+'/', httpOnly=True, sameSite='Strict')])
                page = context.new_page()

                def route_only_generated_page(route):
                    req = route.request
                    if req.method != 'GET' or req.url not in (origin+'/cases', origin+'/members'):
                        route.abort()
                        return
                    received = req.header_value('cookie')
                    if received != cookie:
                        route.abort()
                        return
                    code, html, _ = get(req.url[len(origin):], received)
                    route.fulfill(status=code, content_type='text/html; charset=utf-8', body=html)

                context.route('**/*', route_only_generated_page)
                results = []
                for path in ['/cases', '/members']:
                    start.wait()
                    response = page.goto(origin+path)
                    if page.evaluate('document.cookie') or not page.locator('main h1').count():
                        raise RuntimeError('unexpected workbench context')
                    results.append(response.status)
                return results
            finally:
                instance.close()

    with ThreadPoolExecutor(max_workers=2) as pool:
        if list(pool.map(visit, (owner, analyst))) != [[200, 200], [200, 403]]:
            raise RuntimeError('concurrent browser role boundary failed')
    return browser.name
