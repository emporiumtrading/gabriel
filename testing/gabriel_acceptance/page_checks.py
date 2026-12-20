"""Inspect generated workbench HTML in an offline, temporary Chromium profile."""
from playwright.sync_api import sync_playwright


def inspect_pages(browser, pages):
    results = []
    with sync_playwright() as driver:
        instance = driver.chromium.launch(executable_path=str(browser), chromium_sandbox=True,
                                          headless=True, args=['--disable-background-networking'])
        try:
            for width in (390, 768, 1280):
                for name, html in pages.items():
                    page = instance.new_page(offline=True, reduced_motion='reduce',
                                             viewport=dict(width=width, height=900))
                    try:
                        page.set_content(html)
                        session = page.context.new_cdp_session(page)
                        checks = {}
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
                            return {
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
                        page.keyboard.press('Tab')
                        checks['skip'] = page.evaluate("""() => document.activeElement.matches('a[href="#main"]') &&
                            getComputedStyle(document.activeElement).outlineStyle!=='none'""")
                        page.keyboard.press('Enter')
                        checks['destination'] = page.evaluate("location.hash === '#main'")
                        results.append(dict(route=name, width=width, failed=[k for k,v in checks.items() if not v]))
                    finally:
                        page.close()
        finally:
            instance.close()
    return results
