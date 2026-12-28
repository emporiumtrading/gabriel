"""Operator-run companion to a dedicated, visible Playwright lab profile.

No browser debugging socket, session export, vendor API, or provider credential.
The gateway extension keeps its normal, separate account requirements.
"""
import html
import json
from pathlib import Path
import re
import subprocess
import sys
from time import monotonic
from urllib.parse import urlencode, urlsplit, parse_qs

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tooling.scripts.gabriel_surface import discover
from gabriel.identity.hunt_comparison import reassess, referrals
from gabriel.identity.hunt_render import (
    handoff_label,
    coverage_summary,
    render_findings,
)
from gabriel.identity.surface_memory import SurfaceMemory
from gabriel.identity.page_context import understand, section, rank_links, same_site

PATH = "/en-US/app/search/search"
LAB = re.compile(r"https://[a-z0-9-]{1,63}\.novnc\.[a-z0-9-]{1,63}\.vm\.tryhackme\.com")
FIXTURE = "https://generated.invalid"
MAX_JOBS = 7
ADAPTIVE_JOBS = 12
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
    adaptive=False,
    approved_search_limit=MAX_JOBS,
    open_review=False,
    resume_from=None,
    priorities=None,
    specialist_model=None,
):
    if (
        approved is not True
        or source == panel
        or panel.url != "about:blank"
        or source.context != panel.context
    ):
        raise Halt("A separate blank panel and explicit lab approval are required")
    if (
        type(adaptive) is not bool
        or type(open_review) is not bool
        or (open_review and (not adaptive or approved_search_limit is not None))
        or (
            not open_review
            and (
                type(approved_search_limit) is not int
                or approved_search_limit != (ADAPTIVE_JOBS if adaptive else MAX_JOBS)
            )
        )
        or (adaptive and search_approved is not True)
    ):
        raise Halt("Separate approval for the selected search limit is required")
    blocked = tuple(blocked)
    if any(not isinstance(name, str) or name.startswith("-") for name in blocked):
        raise Halt("Invalid stage exclusion")
    prior = []
    saved_focus = False
    if priorities is not None and resume_from is None:
        raise Halt("Specialist priorities require an approved continuation")
    if resume_from is not None:
        if (
            not open_review
            or archive is None
            or archive is resume_from
            or not archive.writable
        ):
            raise Halt(
                "Continuation needs separate approval and a fresh output archive"
            )
        prior = resume_from.continuation(case, origin, blocked)
        prior_scope = resume_from.recover()
        archived_focus = prior_scope.get("priorities")
        if priorities is None:
            priorities = archived_focus
        saved_focus = archived_focus is not None and archived_focus == priorities
        if (prior_scope.get("terminal") or {}).get("handoffs_v1") and not saved_focus:
            raise Halt("Continuation must preserve the original specialist citations")
        if priorities is not None:
            from gabriel.identity.hunt_reasoning import check_priorities

            check_priorities(priorities, len(prior))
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
        capacity = getattr(archive, "max_receipts", 0)
        if (
            adaptive
            and capacity is not None
            and (open_review or capacity < ADAPTIVE_JOBS)
        ):
            raise Halt("Update the local archive writer before adaptive review")
        if (
            search_approved is not True
            or archive.case != case
            or archive.origin != origin
        ):
            raise Halt("Separate matching case archive required")
    deadline = float("inf") if open_review else monotonic() + 600
    if not same_site(origin, source.url):
        raise Halt("Choose a plain HTTPS page on the approved site")
    if search_approved is True:
        identify_search(source, origin)
    if specialist_model and (
        (priorities is not None and not (saved_focus and supervisor))
        or not open_review
        or archive is None
        or (not prior and not supervisor)
    ):
        raise Halt(
            "Device review requires an archived open review with supervision or a verified continuation"
        )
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
    if open_review:
        display = display.replace(
            "up to seven read-only searches · ten minutes",
            "read-only searches until leads are exhausted or you stop",
        )
    elif adaptive and search_approved:
        display = display.replace(
            "up to seven read-only searches", "up to twelve read-only searches"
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
    reviews = []
    comparisons = []
    raised_changes = {}
    handoffs = []
    pending_handoff = None
    check_sources = {}
    if prior:
        from gabriel.identity.hunt_comparison import rebuild

        terminal = prior_scope["terminal"]
        comparisons = rebuild(prior, terminal.get("comparisons_v1", []))
        if terminal.get("handoffs_v1") and not specialist_model:
            handoffs = list(resume_from.replay(image)["live_handoffs"])
    if specialist_model:
        from tooling.scripts.gabriel_local_supervisor import specialist_round
        from gabriel.identity.hunt_reasoning import local_observations

        def check():
            guard(panel, source, deadline)
            if not same_site(origin, source.url):
                raise Halt("Source moved during review")

        def progress(role, ok):
            panel.locator("#status").evaluate(
                "(n,t)=>n.textContent=t",
                role.replace("_", " ").title()
                + (" · reviewed" if ok else " · unavailable"),
            )

        if prior:
            check()
            snapshot = resume_from.replay(image, include_pending=True)
            if snapshot["receipts"] != prior:
                raise Halt("Continuation changed during review")
            handoffs = list(snapshot.get("live_handoffs", []))
            check_sources.update(snapshot.get("check_sources", {}))
            if not saved_focus:
                priorities, reviews = specialist_round(
                    specialist_model,
                    snapshot,
                    check,
                    progress,
                    pending=snapshot["pending_refs"],
                )
            check()
    if archive is not None:
        retain_verifier(image)
        if prior:
            archive.begin(
                origin, image, blocked, inherited=len(prior), priorities=priorities
            )
        else:
            archive.begin(origin, image, blocked)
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
    if adaptive:
        flags.append("--adaptive")
    if open_review:
        flags.append("--open-review")
    if supervisor:
        flags.append("--supervised")
    if archive is not None:
        flags.append("--checkpoint")
    if prior:
        flags.append("--resume")
    engine = start_engine(image, flags)
    jobs = 0
    failure = None
    try:
        if prior:
            if engine.stdout.readline(128).strip() != '{"restore": true}':
                raise Halt("Planner does not support continuation")
            for receipt in prior:
                guard(panel, source, deadline)
                engine.stdin.write(json.dumps(receipt, separators=(",", ":")) + "\n")
            end = {"restore_count": len(prior)}
            if priorities is not None:
                end["priorities"] = priorities
            engine.stdin.write(json.dumps(end) + "\n")
            engine.stdin.flush()
            if engine.stdout.readline(128).strip() != json.dumps(
                {"restored": len(prior)}
            ):
                raise Halt("Prior review verification failed")
            for receipt in prior:
                archive.append(receipt)
            panel.evaluate(
                """n=>{const li=document.createElement("li");
                li.textContent="Verified "+n+" saved tables. Continuing from Q"+(n+1)+".";
                document.querySelector("#log").append(li)}""",
                len(prior),
            )
        while True:
            line = engine.stdout.readline(8500000)
            if not line:
                raise Halt("Planner ended without a verified report")
            msg = json.loads(line)
            if "accepted" in msg and archive is not None:
                archive.append(msg["accepted"])
                if pending_handoff:
                    handoffs.append(pending_handoff)
                    pending_handoff = None
                engine.stdin.write(json.dumps({"saved": msg["accepted"]["ref"]}) + "\n")
                engine.stdin.flush()
                continue
            if (
                archive is not None
                and archive.position != len(prior) + jobs
                and "report" not in msg
            ):
                raise Halt("Missing checkpoint. No further searches allowed.")
            if "focused" in msg:
                if not reviews or prior or msg != {"focused": archive.position}:
                    raise Halt("Invalid specialist checkpoint")
                archive.save_focus(priorities)
                continue
            if "supervision" in msg and supervisor:
                try:

                    def check():
                        verify_tabs(source)
                        if source.url != current:
                            raise Halt("Approved tab changed")

                    check()
                    if (
                        specialist_model
                        and not prior
                        and not reviews
                        and msg.get("observations")
                        and msg["supervision"]
                        and all(
                            s.startswith("follow_open_") for s in msg["supervision"]
                        )
                    ):
                        snapshot = archive.replay(image, include_pending=True)
                        if len(snapshot["receipts"]) != msg["receipts"]:
                            raise Halt("Specialist checkpoint changed")
                        priorities, reviews = specialist_round(
                            specialist_model,
                            snapshot,
                            check,
                            progress,
                            pending=snapshot["pending_refs"],
                        )
                        check()
                        engine.stdin.write(
                            json.dumps({"priorities": priorities}) + "\n"
                        )
                        engine.stdin.flush()
                        continue
                    comparison = None
                    handoff = None
                    if (
                        (reviews or saved_focus)
                        and specialist_model
                        and msg["supervision"]
                        and all(
                            stage.startswith("follow_open_")
                            for stage in msg["supervision"]
                        )
                    ):
                        from tooling.scripts.gabriel_comparison import design

                        saved = archive.recover()["receipts"]
                        if (
                            len(saved) != msg["receipts"]
                            or saved[: len(snapshot["receipts"])]
                            != snapshot["receipts"]
                        ):
                            raise Halt("Specialist checkpoint changed")
                        if msg.get("feedback"):
                            from tooling.scripts.gabriel_handoff import (
                                consult,
                                waiting_roles,
                            )

                            if msg.get("sources"):
                                from gabriel.identity.hunt_followup import requesters

                                msg["returning"] = sorted(
                                    requesters(saved, check_sources, handoffs)
                                )
                                msg["waiting"] = waiting_roles(
                                    handoffs, saved, check_sources, msg["sources"]
                                )
                                check_sources[f"Q{len(saved) + 1}"] = msg["sources"]

                            def requesting(role):
                                panel.locator("#status").evaluate(
                                    "(n,t)=>n.textContent=t",
                                    role.replace("_", " ").title()
                                    + " · evaluating the next check",
                                )

                            handoff = consult(
                                specialist_model,
                                msg,
                                saved,
                                check,
                                requesting,
                                history=handoffs,
                            )
                        refreshed = reassess(saved, comparisons)["current"]
                        comparison = design(specialist_model, saved, check, refreshed)
                        if comparison:
                            comparisons.append(dict(comparison, checkpoint=len(saved)))
                        # Prioritize challenges to earlier assumptions, even
                        # when the model has exhausted new comparisons.
                        changed = []
                        for row in refreshed:
                            key = row["earlier"], row["later"], row["field"]
                            delta = row["changes"]
                            if any(delta.values()) and raised_changes.get(key) != delta:
                                changed.append(row)
                        if changed:
                            comparison = max(
                                changed,
                                key=lambda r: (
                                    r["changes"]["withdrawn"],
                                    r["changes"]["contested"],
                                    r["checkpoint"],
                                ),
                            )
                            key = (
                                comparison["earlier"],
                                comparison["later"],
                                comparison["field"],
                            )
                            raised_changes[key] = comparison["changes"]
                    hints = {}
                    if comparison:
                        hints["comparison"] = comparison
                    if handoff:
                        hints["handoff"] = handoff
                    stage = supervisor.stage(msg, check, **hints)
                    if handoff:
                        pending_handoff = dict(
                            handoff, selected=stage.removeprefix("follow_open_")
                        )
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
                        }.get(
                            stage,
                            stage.replace("follow_open_", "")
                            .replace("follow_", "")
                            .replace("_", " "),
                        )
                    if stage in msg.get("cited", []):
                        label += " · linked to a prior specialist citation"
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
                if prior:
                    report["inherited"] = len(prior)
                report["surface"] = surface
                report["other_views"] = other_views
                if supervisor:
                    report["supervision"] = supervisor.log.copy()
                    report["specialist_model_used"] = report["model_used"]
                    report["model_used"] = bool(supervisor.log)
                    report["routing_model"] = (
                        "Apple on-device via native Hermes" if supervisor.log else None
                    )
                if comparisons:
                    report["local_comparisons"] = comparisons
                    report["comparison_review"] = reassess(
                        report["receipts"], comparisons
                    )
                if reviews:
                    report["specialist_opinions"] = reviews
                    report["specialist_sources"] = local_observations(snapshot)
                    report["specialist_model_used"] = True
                    report["model_used"] = True
                if handoffs:
                    report["live_handoffs"] = handoffs
                    if handoffs[-1]["size"] >= len(prior) and any(
                        value != "unavailable"
                        for turn in handoffs
                        if turn["size"] >= len(prior)
                        for value in turn["requests"].values()
                    ):
                        report["specialist_model_used"] = True
                        report["model_used"] = True
                report["interruption"] = failure
                if (reviews or (saved_focus and specialist_model and jobs)) and not failure:
                    from tooling.scripts.gabriel_local_supervisor import review_returns
                    from tooling.scripts.gabriel_closing_review import close_review

                    def guard_return():
                        verify_tabs(source)
                        if source.url != current:
                            raise Halt("Approved tab changed")

                    def returning(role, _):
                        panel.locator("#status").evaluate(
                            "(n,t)=>n.textContent=t",
                            role.replace("_", " ").title()
                            + " · reviewing follow-up results",
                        )

                    try:
                        from tooling.scripts.gabriel_comparison import complete_timeline

                        def timeline_progress(count):
                            panel.locator("#status").evaluate(
                                "(n,t)=>n.textContent=t",
                                f"Gabriel · reviewing {count} remaining timeline comparisons",
                            )

                        try:
                            report["timeline_status"] = complete_timeline(
                                specialist_model,
                                report["receipts"],
                                comparisons,
                                guard_return,
                                timeline_progress,
                            )
                        finally:
                            if comparisons:
                                report["local_comparisons"] = comparisons
                                report["comparison_review"] = reassess(
                                    report["receipts"], comparisons
                                )
                        if (
                            report.get("focus_history")
                            or handoffs
                            or referrals(report.get("comparison_review", {}))
                        ):
                            report["returned_reviews"] = review_returns(
                                specialist_model, report, guard_return, returning
                            )
                        report["closing_review"] = close_review(
                            specialist_model, report, guard_return,
                            lambda role: returning(role, True),
                        )
                    except Halt as exc:
                        failure = report["interruption"] = str(exc)
                    finally:
                        archive.finish(report)
                elif archive is not None:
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
                if (
                    failure
                    or source.url != current
                    or (
                        approved_search_limit is not None
                        and jobs >= approved_search_limit
                    )
                ):
                    raise Halt("Source changed or search limit reached")
                jobs += 1
                status = (
                    "Q"
                    + str(len(prior) + jobs)
                    + " · "
                    + plan["stage"]
                    .replace("follow_open_", "follow up with ")
                    .replace("follow_", "follow up with ")
                    .replace("_", " ")
                )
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
                        (msg["hypothesis"] or {}).get("text", "")
                        if len(prior) + jobs == 3
                        else "",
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
        # Drain a possible final report on early archive failure, so a full
        # stdout pipe cannot hide the original exception behind a timeout.
        engine.stdin = None
        engine.communicate(timeout=15)
