"""Operator-run companion to a dedicated, visible Playwright lab profile.

No browser debugging socket, session export, vendor API, or provider credential.
The gateway extension keeps its normal, separate account requirements.
"""
import html
import json
from datetime import datetime, timezone
from pathlib import Path
import re
import subprocess
import sys
from time import monotonic
from urllib.parse import urlencode, urlsplit, parse_qs

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tooling.scripts.gabriel_surface import discover
from gabriel.identity.surface_memory import SurfaceMemory
from gabriel.identity.page_context import understand, section, rank_links, same_site

PATH = "/en-US/app/search/search"
LAB = re.compile(r"https://[a-z0-9-]{1,63}\.novnc\.[a-z0-9-]{1,63}\.vm\.tryhackme\.com")
FIXTURE = "https://generated.invalid"
MAX_JOBS = 7
PANEL = """<!doctype html><html lang="en"><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';base-uri 'none'">
<title>Gabriel · Blind review</title>
<style>
body{background:#0b1521;color:#dce7ef;font:15px/1.45 system-ui;margin:auto;max-width:900px;padding:18px}
header{position:sticky;top:0;background:#0b1521;padding:10px 0;border-bottom:1px solid #405066}
small{letter-spacing:.1em;color:#efca89}h1,h2{margin:4px 0;font-size:21px}h2{font-size:17px;color:#92d2c6}
button{float:right;padding:.6rem 1rem;background:#ffdca0;color:#191e25;font:inherit;font-weight:bold;border:0;border-radius:5px;cursor:pointer}
details,li{padding:7px 0;border-bottom:1px solid #314459;overflow-wrap:anywhere}
summary{cursor:pointer;color:#ffda97}p{margin:6px 0 10px}pre{white-space:pre-wrap;overflow-wrap:anywhere}
#status{color:#a2dfd6}#log{padding-left:22px}.quiet{color:#a5bacb}
.sources{overflow-x:auto}.sources table{width:100%;border-collapse:collapse;font-variant-numeric:tabular-nums}
.sources th,.sources td{padding:8px 6px;border-bottom:1px solid #314459;text-align:right;vertical-align:top}
.sources tr>:first-child{text-align:left;overflow-wrap:anywhere;max-width:24em}.sources thead{color:#a2dfd6}
</style><header><button id="stop">Stop</button><small>GABRIEL / LAB ONLY</small>
<h1>Blind Splunk review</h1><div id="status" role="status">Checking console</div></header>
<p class="quiet">One approved tab · up to seven read-only searches · ten minutes · local rules only. Stop prevents the next request. A submitted job may finish.</p>
<ol id="log"></ol><section id="findings"></section></html>"""


class Halt(Exception):
    pass


def identify_search(page, origin):
    if not (origin == FIXTURE or LAB.fullmatch(origin)) or page.url != origin + PATH:
        raise Halt("Unapproved origin or starting page")
    if (
        not re.search(r"\bSplunk\b", page.title(), re.I)
        or not page.get_by_text("Search History", exact=True).first.is_visible()
    ):
        raise Halt("Unrecognized console. No searches sent.")
    if page.locator(
        "input[type=password], [data-gabriel-account], [data-testid=username], [aria-label=Account]"
    ).count():
        raise Halt("Login or account-bound console. Use verified account pairing.")


def approved_url(origin, spl):
    # Only the local, pinned planner produces SPL. Reject unexpected commands
    # even if a feed contains strings resembling SPL or navigation controls.
    if not (origin == FIXTURE or LAB.fullmatch(origin)) or not re.fullmatch(
        r"index=\* earliest=\d+ latest=(?:now|\d+) \| head 50000 .{1,3000}", spl
    ):
        raise Halt("Search outside lab policy")
    syntax = re.sub(r'"(?:[^"\\]|\\.)*"', '""', spl)
    if any(c in spl for c in ("'", "\n", "\r", ";", chr(96))) or any(
        x.strip().split()[0]
        not in {
            "head",
            "eval",
            "stats",
            "where",
            "table",
            "sort",
            "appendpipe",
            "streamstats",
            "rename",
        }
        for x in syntax.split("|")[1:]
    ):
        raise Halt("Unexpected search command")
    if (
        syntax.count("[") != 1
        or syntax.count("]") != 1
        or "[ stats count as records | where records=0 | eval count=0 ]" not in spl
    ):
        raise Halt("Unapproved subsearch")
    return (
        origin
        + PATH
        + "?"
        + urlencode(
            {
                "q": "search " + spl,
                "earliest": "0",
                "latest": "now",
                "display.page.search.tab": "statistics",
                "display.statistics.count": "50",
            }
        )
    )


def start_engine(image, blocked):
    if not re.fullmatch("sha256:[a-f0-9]{64}", image):
        raise Halt("Pinned image required")
    return subprocess.Popen(
        [
            "docker",
            "run",
            "--rm",
            "--pull=never",
            "-i",
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--memory=384m",
            "--cpus=1",
            "--entrypoint",
            "python",
            image,
            "-B",
            "-m",
            "gabriel.identity.hunt_session",
            *sorted(blocked),
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
    )


def guard(panel, source, deadline):
    if panel.is_closed() or source.is_closed() or monotonic() >= deadline:
        raise Halt("Closed or expired")
    if not panel.evaluate("()=>document.getElementById('stop')?.disabled===false"):
        raise Halt("Stopped by analyst")


def search(source, panel, origin, plan, deadline):
    approved_url(origin, plan["spl"])
    guard(panel, source, deadline)
    # Use a verified blank editor and an explicit Search control. Never
    # overwrite analyst input, reuse an old job or touch a saved search.
    if source.url != origin + PATH:
        initial = source.goto(
            origin + PATH, wait_until="domcontentloaded", timeout=15000
        )
        if not initial or not initial.ok:
            raise Halt("Search screen unavailable")
    source.get_by_text("Search History", exact=True).first.wait_for(timeout=12000)
    identify_search(source, origin)
    editor = source.locator(".search-field-wrapper .ace_editor:visible")
    launch = source.locator('.search-button a[aria-label="Search Button"]:visible')
    if editor.count() != 1 or launch.count() != 1:
        raise Halt("Unverified search control")

    def content():
        return editor.evaluate(
            """n=>Array.from(n.querySelectorAll('.ace_line')).map((l,i)=>{const t=l.textContent;return i&&t.startsWith(String.fromCharCode(160).repeat(4))?t.slice(4):t}).join('').replaceAll(String.fromCharCode(160),' ').trim()"""
        )

    if content():
        raise Halt("The search field is already occupied")
    guard(panel, source, deadline)
    editor.click(timeout=2200)
    if not editor.evaluate("n=>n.contains(document.activeElement)"):
        raise Halt("Editor focus changed")
    source.keyboard.insert_text(plan["spl"])
    source.wait_for_timeout(450)
    if content() != plan["spl"] or source.url != origin + PATH:
        raise Halt("Query rendering unverified")
    guard(panel, source, deadline)
    launch.click(timeout=3000)
    end = min(monotonic() + 70, deadline)
    last = None
    stable = 0
    while monotonic() < end:
        source.wait_for_timeout(550)
        guard(panel, source, deadline)
        url = urlsplit(source.url)
        if "https://" + url.netloc != origin or url.path != PATH or url.fragment:
            raise Halt("Source scope changed")
        if not url.query:
            continue
        if parse_qs(url.query).get("q") not in (
            ["search " + plan["spl"]],
            [plan["spl"]],
        ):
            raise Halt("Search changed")
        if source.locator("input[type=password]").count():
            raise Halt("Sign-in required")
        table = source.evaluate(
            """marker=>{
         const candidates=Array.from(document.querySelectorAll('table')).filter(t=>t.offsetWidth&&t.rows.length&&
            Array.from(t.rows[0].cells).some(c=>c.innerText.trim()===marker));
         if(candidates.length!==1 || candidates[0].rows.length<2 || candidates[0].rows.length>51)return null;
         return Array.from(candidates[0].rows,r=>Array.from(r.cells,c=>c.innerText.trim()))
        }""",
            plan["marker"],
        )
        if not table:
            if source.locator(".alert-error:visible,.message.error:visible").count():
                raise Halt("Console reported a search error")
            continue
        stable = stable + 1 if table == last else 0
        last = table
        if stable >= 3:
            return table
    raise Halt("No stable, uniquely marked aggregate table before timeout")


def handoff_label(request):
    return " → ".join(
        request[key].replace("_", " ").title() for key in ("sender", "recipient")
    )


def coverage_summary(report):
    """Count inventory observations once, never add overlapping projections."""
    group = next(
        (q for q in report.get("receipts", []) if q["stage"] == "inventory"), None
    )
    if not group or not group["rows"]:
        return ""
    sources = {}
    for index, row in enumerate(group["rows"], 1):
        name = row["stream"]
        item = sources.setdefault(name, dict(count=0, refs=[]))
        item["count"] += row["count"]
        item["refs"].append(str(index))
    ref = html.escape(group["ref"])
    out = [
        '<h2>Source coverage</h2><div class="sources"><table><thead><tr><th scope="col">Reported source</th><th scope="col">Records</th><th scope="col">'
        + ref
        + " rows</th></tr></thead><tbody>"
    ]
    for name, row in sorted(
        sources.items(), key=lambda item: (-item[1]["count"], item[0])
    ):
        out.append(
            f'<tr><th scope="row">{html.escape(name)}</th><td>{row["count"]:,}</td><td>{", ".join(row["refs"])}</td></tr>'
        )
    out.append(
        '</tbody></table></div><p class="quiet">Counts cover the displayed inventory groups. The other searches can include the same events.</p>'
    )
    check = next(
        (
            c
            for c in report.get("challenges", [])
            if c["name"] == "check_evidence_field_coverage"
        ),
        None,
    )
    if not check:
        out.append("<p>Field coverage was not measured for this inventory.</p>")
    else:
        requests = []
        for field, source in [
            ("mailrows", "mail delivery records with message references"),
            ("webrows", "web or proxy request logs"),
            ("zonerows", "download origin metadata"),
            ("auditrows", "file or share access audit records"),
            ("outrows", "network flow records with outbound bytes and destinations"),
        ]:
            if check["metrics"].get(field) == 0:
                requests.append("<li>" + source + "</li>")
        if requests:
            out.append(
                "<h2>Evidence still needed</h2><p>These fields were absent from the sample. Check collection and field mappings before requesting additional sources.</p><ul>"
                + "".join(requests)
                + "</ul>"
            )
    return "".join(out)


def render_findings(report):
    def e(x):
        return html.escape(str(x))

    out = ["<h2>Assessment · " + e(report.get("assessment", "Incomplete")) + "</h2>"]
    out.append(coverage_summary(report))
    if report.get("supervision"):
        out.append(
            "<h2>Gabriel · investigation decisions</h2><p>Gabriel prioritizes approved views and checks. Specialists evaluate the evidence locally.</p>"
        )
        for decision in report["supervision"]:
            out.append(
                "<p>"
                + e(decision["selected"])
                + " · "
                + str(len(decision["options"]))
                + " options</p>"
            )
    if report.get("replayed"):
        out.append(
            "<p>Offline replay of saved receipts. No new search was submitted.</p>"
        )
    for text in report.get("observations", []):
        out.append("<p>" + e(text) + "</p>")
    if report.get("scope"):
        out.append(
            "<h2>Devices and account labels</h2><p>These devices have review leads. This list does not establish compromise. Account labels apply only to the cited rows. Rows are numbered from 1 within each search receipt.</p>"
        )
        for entity in report["scope"]:
            out.append(
                "<details><summary>"
                + e(entity["device"])
                + " · "
                + e(", ".join(k.replace("_", " ") for k in entity["observations"]))
                + "</summary>"
            )
            for title, field in [
                ("Observations", "observations"),
                ("Account labels", "labels"),
            ]:
                out.append("<p><strong>" + title + "</strong></p>")
                if not entity[field]:
                    out.append("<p>No usable labels on these rows.</p>")
                for key, refs in entity[field].items():
                    name = key.replace("_", " ") if field == "observations" else key
                    out.append("<p>" + e(name) + " · " + e(", ".join(refs)) + "</p>")
            out.append("</details>")
    if report.get("challenges"):
        out.append(
            "<h2>Competing explanations</h2><p>Local comparisons use sampled group endpoints. A missing match cannot exclude activity.</p>"
        )
        for challenge in report["challenges"]:
            out.append(
                "<details open><summary>"
                + e(challenge["question"])
                + "</summary><p class=quiet>"
                + e(
                    challenge["role"].replace("_", " ").title()
                    + " · "
                    + ", ".join(challenge["evidence"])
                )
                + "</p><p>"
                + e(challenge["finding"])
                + "</p><p>"
                + e(challenge["challenge"])
                + "</p></details>"
            )
    if report.get("surface"):
        surface = report["surface"]
        out.append(
            "<details open><summary>Interface coverage · "
            + str(surface["views"])
            + " views</summary><p>"
            + e(surface["limits"])
            + "</p><p>"
            + e(
                f"{surface['controls']} controls seen · {surface.get('component_controls', 0)} in open components · {surface.get('accessible_names', 0)} names verified by accessibility snapshot · {surface['interactions']} interactions · {surface['verified_changes']} visible changes · {surface['remaining_links']} eligible links pending"
            )
            + "</p>"
        )
        for view in surface["inspections"]:
            counts = ", ".join(
                f"{v} {k}" for k, v in sorted(view["kind_counts"].items())
            )
            out.append(
                "<details><summary>View "
                + e(view["view"])
                + " · "
                + e(counts)
                + "</summary><p>"
                + e(" · ".join(view["sections"]) or "No recognized section labels")
                + "</p><p>"
                + e(f"{view['tables']} tables · {view['frames']} frames excluded")
                + "</p></details>"
            )
        out.append("</details>")
    if report.get("correlation"):
        c = report["correlation"]
        out.append(
            "<h2>Incident scoping · correlate system events</h2><p>"
            + e(
                f"{c['pairs']} pairs of groups on the same device within five minutes across {', '.join(c['evidence'])}. Groups can overlap or describe the same event."
            )
            + "</p>"
        )
    for request in report.get("requests", []):
        out.append(
            "<h2>"
            + e(handoff_label(request))
            + "</h2><p>"
            + e(
                ", ".join(request["evidence"])
                + " · "
                + request["question"]
                + " · "
                + (request["answer"] or "Unanswered")
            )
            + "</p>"
        )
    if report.get("chronology"):
        out.append("<h2>Source timestamps · UTC · clock offsets unverified</h2>")
        for item in report["chronology"]:
            out.append(
                "<p>"
                + e(
                    item["ref"]
                    + " · "
                    + datetime.fromtimestamp(item["time"], timezone.utc).strftime(
                        "%Y-%m-%d %H:%M:%S"
                    )
                    + " · "
                    + item["device"]
                    + " · "
                    + item["description"]
                )
                + "</p>"
            )
    for text in report["gaps"]:
        out.append('<p class="quiet">' + e(text) + "</p>")
    counts = {
        role: sum(
            bool(s["executed"] and s["evidence"])
            for s in [item["skill"], *item.get("additional_skills", [])]
        )
        for role, item in report["roles"].items()
    }
    out.append(
        f"<h2>Specialists · {sum(n > 0 for n in counts.values())} of {len(counts)} "
        f"ran evidence-linked skills ({sum(counts.values())} calls)</h2>"
    )
    for role, item in report["roles"].items():
        skill = item["skill"]
        runs = counts[role]
        label = (
            ("Ran " if skill["executed"] else "Skipped ")
            + skill["name"].replace("_", " ")
            + " · "
            + skill["status"].replace("_", " ")
        )
        metrics = " · ".join(
            k.replace("_", " ") + " " + str(v) for k, v in skill["metrics"].items()
        )

        out.append(
            "<details><summary>"
            + e(role.replace("_", " ").title())
            + " · "
            + e(", ".join(item["evidence"]) or "abstained")
            + " · "
            + e(
                f"{runs} local skill" + ("s" if runs != 1 else "")
                if runs
                else "No skill ran · " + skill["status"].replace("_", " ")
            )
            + "</summary><p><strong>"
            + e(label)
            + "</strong><br>"
            + e(
                metrics + " · " + ", ".join(skill["evidence"])
                if skill["executed"]
                else "Required facts unavailable"
            )
            + "</p><p>"
            + e(item["finding"])
            + " "
            + e(item["challenge"])
            + " Confidence: "
            + e(item["confidence"])
            + "</p>"
        )
        for extra in item.get("additional_skills", []):
            label = (
                extra["name"].replace("_", " ")
                + " · "
                + extra["status"].replace("_", " ")
            )
            detail = " · ".join(
                k.replace("_", " ") + " " + str(v) for k, v in extra["metrics"].items()
            )
            out.append(
                "<p><strong>"
                + e(label)
                + "</strong> · "
                + e(", ".join(extra["evidence"]))
                + "<br>"
                + e(detail)
                + "</p>"
            )
        out.append("</details>")
    out.append(
        "<h2>Handoffs</h2><p>Matching rows connect checks on the same sample. They do not provide independent confirmation.</p>"
    )
    for item in report.get("exchanges", []):
        out.append(
            "<details><summary>"
            + e(handoff_label(item))
            + " · "
            + e(item.get("status", "unverified"))
            + "</summary>"
        )
        if item.get("question"):
            out.append("<p><strong>" + e(item["question"]) + "</strong></p>")
        out.append(
            "<p>"
            + e(item["finding"])
            + "</p><p class=quiet>Sent · "
            + e(", ".join(item.get("sender_evidence", item["evidence"])))
            + "</p>"
        )
        skills = ", ".join(item.get("recipient_skills", [])).replace("_", " ")
        out.append(
            "<p>"
            + e(item["reply"])
            + "</p><p class=quiet>"
            + e(skills or "No linked skill result")
            + " · "
            + e(", ".join(item.get("recipient_evidence", [])) or "No linked receipt")
            + "</p>"
        )
        for link in item.get("links", []):
            out.append("<p>" + e(" · ".join(link)) + "</p>")
        out.append("</details>")
    out.append("<h2>Search receipts · UTC</h2>")
    for q in report["receipts"]:
        out.append(
            "<details><summary>"
            + e(q["ref"] + " · " + q["stage"] + " · " + q["at"])
            + "</summary><pre>"
            + e(json.dumps(q["rows"], indent=2))
            + "</pre><p>"
            + e(q["query"])
            + "</p><small>"
            + e(q["digest"])
            + "</small></details>"
        )
    return "".join(out)


def retain_verifier(image):
    """Keep archived planner IDs reachable across local rebuilds. No case data."""
    if not re.fullmatch(r"sha256:[0-9a-f]{64}", image):
        raise Halt("A pinned local verifier is required")
    tag = "gabriel-hunt-verifier:" + image[7:]
    subprocess.run(
        ["docker", "image", "tag", image, tag],
        check=True,
        capture_output=True,
        timeout=30,
    )
    retained = subprocess.run(
        ["docker", "image", "inspect", "--format", "{{.Id}}", tag],
        check=True,
        capture_output=True,
        text=True,
        timeout=30,
    )
    if retained.stdout.strip() != image:
        raise Halt("Local verifier identity changed")


def offline_report(report):
    if not report.get("replayed") or not report.get("receipts"):
        raise ValueError("Offline replay required")
    return (
        PANEL.split("<header>", 1)[0].replace("Blind review", "Offline review")
        + "<header><small>GABRIEL / OFFLINE</small><h1>Investigation review</h1>"
        + html.escape(report["status"])
        + " · "
        + str(len(report["receipts"]))
        + " receipts</header><section id='findings'>"
        + render_findings(report)
        + "</section></html>"
    )


def show(panel, report):
    panel.evaluate(
        """s=>{document.querySelector('#findings').innerHTML=s;document.querySelector('#stop').hidden=true}""",
        render_findings(report),
    )


SURVEY = """()=>{
const visible=n=>{
 if(n.closest('form,input,textarea,select,script,style,[contenteditable],[hidden],[aria-hidden=true],[download]')||!n.checkVisibility({checkOpacity:true,checkVisibilityCSS:true}))return false;
 const b=n.getBoundingClientRect();
 return b.width>0&&b.height>0&&b.left>=0&&b.right<=innerWidth&&b.top>=0&&b.bottom<=innerHeight&&n.contains(document.elementFromPoint(b.x+b.width/2,b.y+b.height/2))
};
const select=(q,n)=>Array.from(document.querySelectorAll(q)).slice(0,2000).filter(visible).slice(0,n);
return {title:document.title.slice(0,160),headings:select('h1,h2,h3,[role=heading]',12).map(n=>n.innerText.slice(0,160)),
 lines:select('tr,p,li,h1,h2,h3,dt,dd,span,[role=row],main div:not(:has(*))',200).filter(n=>!n.querySelector('form,input,textarea,[contenteditable]')).map(n=>n.innerText.trim().slice(0,160)),
 links:select('a[href]:not([onclick]):not([download])',100).map(n=>n.href)}
}"""


def observe(source, origin):
    if (
        source.is_closed()
        or not same_site(origin, source.url)
        or source.locator("input[type=password]:visible").count()
    ):
        raise Halt("Unsafe or unapproved page")
    snap = source.evaluate(SURVEY)
    links = [link for link in snap["links"] if section(origin, link)]
    summary = understand(snap["title"], snap["headings"], snap["lines"], links)
    return summary, rank_links(links, summary)


def run(
    source,
    panel,
    origin,
    image=None,
    *,
    approved=False,
    search_approved=False,
    memory_root=None,
    case=None,
    blocked=(),
    supervisor=None,
    extra_tabs=(),
    archive=None,
):
    if (
        approved is not True
        or source == panel
        or panel.url != "about:blank"
        or source.context != panel.context
    ):
        raise Halt("A separate blank panel and explicit lab approval are required")
    if extra_tabs and not supervisor:
        raise Halt("Supervisor required for additional tabs")
    participants = [(source, origin), *extra_tabs]
    if supervisor and (
        tuple(o for _, o in participants) != supervisor.origins
        or len({p for p, _ in participants}) != len(participants)
        or any(
            p == panel or p.context != source.context or not same_site(o, p.url)
            for p, o in participants
        )
        or (search_approved and not supervisor.blind)
    ):
        raise Halt("Invalid supervisor scope")
    if archive is not None:
        if (
            search_approved is not True
            or archive.case != case
            or archive.origin != origin
        ):
            raise Halt("Separate matching case archive required")
    deadline = monotonic() + 600
    if not same_site(origin, source.url):
        raise Halt("Choose a plain HTTPS page on the approved site")
    if search_approved is True:
        identify_search(source, origin)
    if archive is not None:
        retain_verifier(image)
        archive.begin(origin, image, blocked)
    display = (
        PANEL
        if search_approved is True
        else PANEL.replace("Blind Splunk review", "Page review")
        .replace("LAB ONLY", "LOCAL ONLY")
        .replace("up to seven read-only searches", "up to five same-site views")
        .replace(
            "A submitted job may finish.",
            "Only visible links are considered. Page labels are unverified.",
        )
    )
    if supervisor:
        display = display.replace(
            "local rules only", "Gabriel and specialists · on-device review"
        )
    panel.set_content(display)
    panel.evaluate(
        """()=>{const b=document.querySelector('#stop');b.onclick=()=>{b.disabled=true;b.innerText='Stopped';document.querySelector('#status').innerText='Stopped'}}"""
    )
    panel.bring_to_front()
    memory = SurfaceMemory(memory_root, case, origin) if memory_root else None
    views = []

    def summary():
        item, _ = observe(source, origin)
        views.append(item)
        panel.evaluate(
            """x=>{let n=document.createElement('li');n.textContent=x.topic+' · '+x.summary;for(const v of x.highlights){let p=document.createElement('p');p.textContent=v;n.append(p)}document.querySelector('#log').append(n)}""",
            item,
        )

    other_views = []
    starting_pages = {tab: tab.url for tab, _ in participants}

    def verify_tabs(moving):
        guard(panel, source, deadline)
        if any(
            p.is_closed() or p.url != starting_pages[p]
            for p, _ in participants
            if p != moving
        ):
            raise Halt("Approved tab changed")

    try:
        for tab, site in extra_tabs:

            def check_extra():
                verify_tabs(tab)
                guard(panel, tab, deadline)

            other_views.append(
                discover(
                    tab,
                    panel,
                    site,
                    check_extra,
                    blind=True,
                    limit=4,
                    supervisor=supervisor,
                )
            )
        surface = discover(
            source,
            panel,
            origin,
            lambda: verify_tabs(source),
            memory,
            blind=search_approved is True,
            limit=6 if search_approved else 5,
            view_callback=None if search_approved else summary,
            supervisor=supervisor,
        )
    except Exception as exc:
        if not panel.is_closed():
            panel.locator("#status").evaluate(
                "(n,t)=>n.textContent=t",
                (
                    str(exc)[:110]
                    if isinstance(exc, (Halt, RuntimeError))
                    else "Interface changed or unavailable"
                )
                + " · stopped before any search",
            )
        raise
    if search_approved is not True:
        panel.evaluate(
            """()=>{document.querySelector('#stop').hidden=true;document.querySelector('#status').innerText='Local review finished · partial coverage'}"""
        )
        return dict(
            views=views,
            surface=surface,
            other_views=other_views,
            status="bounded review",
            scope="same-origin observation",
            model_used=bool(supervisor and supervisor.log),
        )
    source.get_by_text("Search History", exact=True).first.wait_for(
        state="visible", timeout=12000
    )
    identify_search(source, origin)
    guard(panel, source, deadline)
    current = source.url
    flags = list(blocked)
    if supervisor:
        flags.append("--supervised")
    if archive is not None:
        flags.append("--checkpoint")
    engine = start_engine(image, flags)
    jobs = 0
    failure = None
    try:
        while True:
            line = engine.stdout.readline(850000)
            if not line:
                raise Halt("Planner ended without a verified report")
            msg = json.loads(line)
            if "accepted" in msg and archive is not None:
                archive.append(msg["accepted"])
                engine.stdin.write(json.dumps({"saved": msg["accepted"]["ref"]}) + "\n")
                engine.stdin.flush()
                continue
            if archive is not None and archive.position != jobs and "report" not in msg:
                raise Halt("Missing checkpoint. No further searches allowed.")
            if "supervision" in msg and supervisor:
                try:

                    def check():
                        verify_tabs(source)
                        if source.url != current:
                            raise Halt("Approved tab changed")

                    check()
                    stage = supervisor.stage(msg, check)
                    check()
                    active = [
                        name.replace("_", " ") for name, n in msg["skills"].items() if n
                    ]
                    label = (
                        f"Q{msg['receipts']} · {len(active)} of {len(msg['skills'])} specialists ran skills · "
                        + ", ".join(active)
                    )
                    if len(msg["supervision"]) > 1:
                        label += " · Gabriel prioritized " + {
                            "share_window": "login with share activity",
                            "window": "ordered login",
                        }.get(stage, stage)
                    panel.evaluate(
                        """text=>{const li=document.createElement("li");li.textContent=text;document.querySelector("#log").append(li);document.querySelector("#status").textContent=text}""",
                        label,
                    )
                    payload = {"stage": stage}
                except Exception as exc:
                    failure = (
                        str(exc)
                        if isinstance(exc, Halt)
                        else "Supervisor decision unavailable"
                    )
                    payload = {"stop": True}
                engine.stdin.write(json.dumps(payload) + "\n")
                engine.stdin.flush()
                continue
            if "report" in msg:
                report = msg["report"]
                report["surface"] = surface
                report["other_views"] = other_views
                if supervisor:
                    report["supervision"] = supervisor.log.copy()
                    report["specialist_model_used"] = report["model_used"]
                    report["model_used"] = bool(supervisor.log)
                    report["routing_model"] = (
                        "Apple on-device via native Hermes" if supervisor.log else None
                    )
                report["interruption"] = failure
                if archive is not None:
                    archive.finish(report)
                if not panel.is_closed():
                    show(panel, report)
                    panel.locator("#status").evaluate(
                        "(n,t)=>n.textContent=t",
                        failure
                        or report["status"]
                        + " · "
                        + str(len(report["receipts"]))
                        + " receipts",
                    )
                return report
            plan = msg["plan"]
            try:
                guard(panel, source, deadline)
                verify_tabs(source)
                if failure or source.url != current or jobs >= MAX_JOBS:
                    raise Halt("Source changed or search limit reached")
                jobs += 1
                status = "Q" + str(jobs) + " · " + plan["stage"]
                if plan.get("request"):
                    req = plan["request"]
                    status += (
                        " · "
                        + handoff_label(req)
                        + " · "
                        + ", ".join(req["evidence"])
                        + " · "
                        + req["question"]
                    )
                panel.evaluate(
                    """([s,h])=>{document.querySelector('#status').innerText=s;let n=document.createElement('li');n.textContent=s+(h?' · '+h:'');document.querySelector('#log').append(n)}""",
                    [
                        status,
                        (msg["hypothesis"] or {}).get("text", "") if jobs == 3 else "",
                    ],
                )
                table = search(source, panel, origin, plan, deadline)
                guard(panel, source, deadline)
                current = source.url
                payload = {"table": table}
            except Exception as exc:
                failure = (
                    str(exc) if isinstance(exc, Halt) else "Browser check interrupted"
                )
                payload = {"stop": True}
            engine.stdin.write(json.dumps(payload) + "\n")
            engine.stdin.flush()
    finally:
        engine.stdin.close()
        engine.wait(timeout=15)
