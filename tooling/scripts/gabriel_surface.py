"""Scoped browser exploration. No arbitrary clicks or page-supplied instructions."""
from collections import Counter
import re
from urllib.parse import urlsplit
from gabriel.identity.page_context import clean, section, UNSAFE, same_site
from gabriel.identity.surface_memory import fingerprint

SELECTOR = "a[href],button,[role=button],[role=tab],[role=menuitem],summary,[aria-expanded],[aria-haspopup],input[type=search],[role=searchbox],textarea,[contenteditable=true],select,[role=combobox],[role=treeitem],[role=textbox],.ace_editor,.monaco-editor,.cm-editor,.dropdown-toggle,.btn"
SCAN = r"""selector=>Array.from(document.querySelectorAll(selector)).slice(0,1000).flatMap((n,i)=>{
 if(n.closest('[hidden],[inert],[aria-hidden=true]')||!n.checkVisibility({checkOpacity:true,checkVisibilityCSS:true}))return [];
 const b=n.getBoundingClientRect();
 if(b.width<=0||b.height<=0||b.bottom>innerHeight||b.top<0||b.left<0||b.right>innerWidth||!n.contains(document.elementFromPoint(b.left+b.width/2,b.top+b.height/2)))return [];
 const label=(n.getAttribute('aria-label')||n.getAttribute('title')||(n.matches('input,textarea,select,[contenteditable]')?n.getAttribute('placeholder'):n.innerText)||'').trim().slice(0,80);
 const kind=n.matches('.ace_editor,.monaco-editor,.cm-editor,[role=textbox]')?'editor':
 n.matches('.dropdown-toggle')?'menu':n.matches('.btn')?'button':n.matches('input,textarea,[contenteditable],[role=searchbox]')?'input':
 n.matches('select,[role=combobox]')?'selector':n.matches('[role=tab]')?'tab':
 n.matches('[aria-haspopup=menu],[aria-haspopup=true]')?'menu':
 n.matches('summary,[aria-expanded],[role=treeitem]')?'disclosure':n.matches('a[href]')?'link':'button';
 const blocked=!!n.closest('form,[download],[disabled],[aria-disabled=true],[onclick],[contenteditable]')||n.hasAttribute('form')||n.matches('button[type=submit],button[type=reset]')||!!n.closest('[role=dialog]');
 const active=n.matches('[aria-selected=true],[aria-expanded=true],details[open]>summary');
 return [{i,kind,label,blocked,active,href:n.href||''}];
})"""
SAFE_LABEL = re.compile(
    "(?:apps|applications|menu|navigation|more|help|activity|modules|explore|view|show|open|expand|summary|insights|analytics|dashboards?|data|tools|search|history|timeline|events|alerts|incidents|investigations|monitoring|logs|devices|assets|endpoints|workspace|workbooks|reports|overview|details|statistics|performance|markets|finance|financials|news|quotes|prices|charts|metrics|status|network|services|documentation|resources|catalog|categories|products|trends|health|jobs|inventory|threats|detections|security|system|systems|cloud|identity|operations|policies|compliance|risk|vulnerabilities|exposure|activity|configuration|directory|datasets|hunting|discovery|analysis|observability|telemetry|all|sections|top|page|next|previous|and|the|of|&)",
    re.I,
)


def trusted_label(value):
    parts = value.split()
    return (
        bool(parts)
        and len(parts) <= 5
        and all(SAFE_LABEL.fullmatch(x) for x in parts)
        and not UNSAFE.search(value)
    )


def snapshot(source, origin):
    results = []
    for row in source.evaluate(SCAN, SELECTOR):
        name = clean(row["label"])
        kind = row["kind"]
        href = row["href"]
        approved = not row["blocked"] and bool(name) and not UNSAFE.search(name)
        link = approved and kind == "link" and section(origin, href)
        expand = (
            approved
            and kind in ("tab", "disclosure", "menu")
            and trusted_label(name)
            and not row["active"]
            and (not href or href == source.url or href == source.url + "#")
        )
        key = fingerprint("\n".join((source.url, kind, name, href)))
        results.append(
            dict(
                key=key,
                source=fingerprint(source.url),
                destination=fingerprint(href) if link else None,
                kind=kind,
                name=name if trusted_label(name) else kind,
                i=row["i"],
                url=href if link else None,
                expand=expand,
                visited=row["active"],
            )
        )
    return results


def discover(
    source, panel, origin, check, memory=None, blind=False, limit=6, view_callback=None
):
    start = source.url
    prior = memory.read() if memory and not blind else {}
    seen = {}
    queue = []
    visited = set()
    current = start
    actions = []
    global_menus = set()
    inspections = []

    counts = Counter()

    def validate():
        check()
        if (
            source.url != current
            or not same_site(origin, current)
            or source.locator("input[type=password]:visible").count()
        ):
            raise RuntimeError("Surface scope changed")

    def scan():
        validate()
        rows = snapshot(source, origin)
        for row in rows:
            if row["key"] not in seen:
                seen[row["key"]] = row.copy()
                counts[row["kind"]] += 1
            if row["url"] and row["url"] not in visited and row["url"] not in queue:
                queue.append(row["url"])
        return rows

    def announce(label):
        actions.append(label)
        panel.evaluate(
            """text=>{let n=document.createElement('li');n.textContent=text;document.querySelector('#log').append(n);document.querySelector('#status').innerText='Mapping the interface'}""",
            label,
        )

    while len(visited) < limit:
        validate()
        visited.add(current)
        announce(
            "Inspecting view "
            + str(len(visited))
            + " · "
            + urlsplit(current).path.split("/")[-1][:36]
        )
        rows = scan()
        inspections.append(
            dict(
                view=len(visited),
                kind_counts=dict(Counter(x["kind"] for x in rows)),
                sections=sorted(set(r["name"] for r in rows if r["name"] != r["kind"])),
                tables=source.locator("table:visible,[role=grid]:visible").count(),
                frames=source.locator("iframe:visible").count(),
            )
        )
        if view_callback:
            view_callback()
        # Scroll only the document. Never click through overlays or disabled controls.
        for step in range(2):
            validate()
            if not source.evaluate(
                "()=>{if(scrollY+innerHeight>=document.documentElement.scrollHeight-2)return false;window.scrollBy(0,Math.floor(innerHeight*.77));return true}"
            ):
                break
            source.wait_for_timeout(180)
            scan()
        source.evaluate("()=>window.scrollTo(0,0)")
        source.wait_for_timeout(180)
        # Scroll independent navigation panes without touching editors or forms.
        panes = source.locator(
            "nav:visible,aside:visible,[role=navigation]:visible,[role=tree]:visible,[role=menu]:visible"
        )
        for pane in panes.all()[:4]:
            validate()
            start_y = pane.evaluate("n=>n.scrollTop")
            for _ in range(3):
                validate()
                if not pane.evaluate(
                    """n=>{
                    if(n.closest('form,[contenteditable]') || !/auto|scroll/.test(getComputedStyle(n).overflowY) ||
                       n.clientHeight < 40 || n.scrollTop+n.clientHeight>=n.scrollHeight-1)return false;
                    n.scrollTop+=Math.floor(.8*n.clientHeight);return true
                }"""
                ):
                    break
                source.wait_for_timeout(150)
                scan()
            validate()
            pane.evaluate("(n,y)=>n.scrollTop=y", start_y)
        rows = scan()
        for _ in range(4 if len(visited) == 1 else 2):
            choices = [
                r
                for r in rows
                if r["expand"]
                and not seen[r["key"]]["visited"]
                and not seen[r["key"]].get("attempted")
                and not (r["kind"] == "menu" and r["name"] in global_menus)
            ]
            if not choices:
                break
            choice = min(
                choices, key=lambda r: bool(prior.get(r["key"], {}).get("visited"))
            )
            validate()
            control = source.locator(SELECTOR).nth(choice["i"])
            # Re-bind immediately before interaction. A DOM reorder invalidates the choice.
            if not any(r == choice for r in snapshot(source, origin)):
                break
            if control.evaluate(
                "n=>!!n.closest('form,[download],[disabled],[aria-disabled=true],[onclick]')"
            ):
                break
            control.click(timeout=2200)
            source.wait_for_timeout(360)
            validate()
            newer = scan()
            if choice["kind"] == "tab" and view_callback:
                view_callback()
            seen[choice["key"]]["attempted"] = True
            changed = {x["key"] for x in newer} != {x["key"] for x in rows} or any(
                r["key"] == choice["key"] and r["visited"] for r in newer
            )
            seen[choice["key"]].update(visited=changed, changed=changed)
            announce(
                choice["kind"].title()
                + " · "
                + choice["name"]
                + (" · changed" if changed else " · change unverified")
            )
            if choice["kind"] == "menu":
                global_menus.add(choice["name"])
                source.keyboard.press("Escape")
                source.wait_for_timeout(180)
            rows = scan()
        validate()
        if len(visited) >= limit or not queue:
            break
        # Prior memory informs order only. Reuse never grants a destination.
        queue.sort(
            key=lambda u: bool(
                next(
                    (
                        prior.get(r["key"], {}).get("visited")
                        for r in seen.values()
                        if r["url"] == u
                    ),
                    False,
                )
            )
        )
        destination = queue.pop(0)
        if not section(origin, destination):
            raise RuntimeError("Route changed")
        response = source.goto(
            destination, wait_until="domcontentloaded", timeout=15000
        )
        if not response or not response.ok:
            raise RuntimeError("Section unavailable")
        current = destination
        source.wait_for_timeout(850)
    validate()
    if current != start and blind:
        response = source.goto(start, wait_until="domcontentloaded", timeout=15000)
        current = start
        if not response or not response.ok:
            raise RuntimeError("Source unavailable")
        source.wait_for_timeout(1000)
        validate()
    for r in seen.values():
        if r["url"] in visited:
            r["visited"] = True
    if memory:
        memory.update(seen.values(), blind=blind)
    coverage = dict(
        views=len(visited),
        inspections=inspections,
        kinds=dict(counts),
        controls=len(seen),
        reobserved=len(set(seen) & set(prior)),
        actions=actions.copy(),
        remaining_links=len(queue),
        interactions=sum(bool(r.get("attempted")) for r in seen.values()),
        verified_changes=sum(bool(r.get("changed")) for r in seen.values()),
        opened=sum(bool(r["visited"]) for r in seen.values()),
        limits="Rendered top-frame controls only. Unverified controls, forms, account actions and nested frames excluded.",
    )
    announce(
        str(len(visited))
        + " views · "
        + ", ".join(str(n) + " " + k for k, n in counts.items())
        + " · "
        + str(len(queue))
        + " links pending"
    )
    return coverage
