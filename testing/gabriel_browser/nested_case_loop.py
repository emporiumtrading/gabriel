"""Chromium exercise with synthetic, intercepted pages and the local investigation engine."""
import argparse
from hashlib import sha256
from html import escape
import json
import os
import subprocess
import sys
import time
from unittest.mock import patch
from pathlib import Path
from random import SystemRandom
from tempfile import TemporaryDirectory
from threading import Event, Thread
from uuid import uuid4

from playwright.sync_api import sync_playwright
from gabriel.identity import browser_review, hermes_dispatch
from gabriel.identity.console_orientation import orient
from gabriel.identity.investigation_report import build, replay_questions
from gabriel.identity.local_investigation import LocalRoom, has_review, module_role
from testing.gabriel_browser.offline_case_loop import Device, generate

EXT = Path(__file__).resolve().parents[2] / "gabriel" / "browser_extension"


def markup(content):
    if not content.startswith("\t\t"):
        return "<p>" + escape(content) + "</p>"
    if "\n\t\t" in content:
        tables = content.split("\n\t\t")
        return markup(tables[0]) + "".join(markup("\t\t" + t) for t in tables[1:])
    rows = []
    for line in content.splitlines():
        tag = "th" if line.startswith("\t\t") else "td"
        cells = [f"<{tag}>{escape(value)}</{tag}>" for value in line.lstrip("\t").split("\t")]
        rows.append("<tr>" + "".join(cells) + "</tr>")
    return "<table>" + "".join(rows) + "</table>"


def access_case(condition):
    host, alert, other = (uuid4().hex for _ in range(3))

    def table(columns, values, subject=host):
        return "\t\tHost\t" + columns + "\n\t" + subject + "\t" + values

    data = {
        "alerts": table("Alert ID\tSeverity\tState", alert + "\tHigh\tOpen"),
        "assets": table("Severity\tReachable\tMitigated", "High\tYes\tNo"),
        "audit": table("Identity event\tAuthorized", "MFA disabled\tNo"),
        "events": table("Activity\tOutcome\tCount", "Login\tFailure\t38"),
        "hunting": table("Activity\tOutcome\tCount", "Login\tSuccess\t1"),
        "monitoring": table("Source\tCoverage", "Endpoint\tMissing"),
        "cloud": table("Cloud finding\tState\tAuthorized", "Policy drift\tPresent\tUnknown"),
        "dependencies": table("Response check\tPassed", "Dependencies\tNo"),
        "backups": table("Recovery check\tOutcome\tBaseline", "Restore\tFail\tCurrent"),
        "incidents": table("Activity\tOutcome\tCount", "Process\tSuccess\t2"),
        "logs": table("Identity event\tAuthorized", "Privilege grant\tYes", other),
        "policies": table("Cloud finding\tState\tAuthorized", "Public access\tAbsent\tYes", other),
        "threats": "Indicator match valid until 2028-04-18T00:00:00Z",
        "detections": "Benign detection trial: expected miss, observed miss",
        "endpoints": "Memory dump SHA256: " + sha256(host.encode()).hexdigest(),
        "evidence": table("Source\tCoverage", "Archive\tAvailable", other),
    }
    keys = (host, alert, other)
    if condition in ("peers", "peer-conflict", "peer-scope", "peer-depth"):
        from testing.gabriel_browser.peer_activity import incident
        pages, variants, identifiers = incident()
        keys += identifiers
        data.update(events=pages["outgoing"], hunting=pages["incoming"],
                    logs=pages["process"], incidents=pages["file"])
        data["alerts"] = table("Alert ID\tSeverity\tState", alert + "\tMedium\tResolved")
        data["audit"] = table("Identity event\tAuthorized", "Privilege grant\tYes")
        if condition in ("peer-scope", "peer-depth"):
            # Supply all alternatives before the model selects a question.
            for page, owner in zip(("events", "hunting", "logs"),
                                   ("identity_access", "threat_hunting", "incident_scoping")):
                data[page] += "\n" + variants[owner]
        if condition == "peer-depth":
            for page, owner in zip(("incidents", "evidence", "audit"),
                                   ("identity_access", "threat_hunting", "incident_scoping")):
                data[page] += "\n" + variants[owner+"activity"]
        if condition == "peer-conflict":
            data["evidence"] = variants["denied"]
    if condition in ("overlap", "conflict"):
        from testing.gabriel_browser.overlap_controls import overlap
        operations, identifiers = overlap(condition)
        keys += identifiers
        data.update(operations)
        data["incidents"] = table("Identity event\tAuthorized", "Privilege grant\tYes")
        data["alerts"] = table("Alert ID\tSeverity\tState", alert + "\tMedium\tResolved")
    tabs = [{}, {}]
    for i, name in enumerate(SystemRandom().sample(list(data), len(data))):
        tab = i % 2
        if condition in ("peers", "peer-conflict", "peer-scope", "peer-depth"):
            tab = {"events": 0, "hunting": 1}.get(name, tab)
        tabs[tab][f"https://desk-{tab}.invalid/{name}"] = data[name]
    return tabs, keys


def site(permission, mismatch, separate=None):
    tabs, keys = (access_case(permission) if permission in ("access", "overlap", "conflict", "peers", "peer-conflict", "peer-scope", "peer-depth")
                  else generate(permission, mismatch))
    if separate:
        # Leave the time, size and other keys unchanged to challenge accidental joins.
        page, position = {"trace": ("hunting", 2), "receipt": ("evidence", 4),
                          "authorization": ("policies", 5)}[separate]
        other = uuid4().hex
        for entries in tabs:
            for url in entries:
                if url.endswith("/" + page):
                    assert keys[position] in entries[url]
                    entries[url] = entries[url].replace(keys[position], other)
        keys = (*keys, other)
    pages = {}
    for i, entries in enumerate(tabs):
        root = f"https://desk-{i}.invalid/overview"
        links = SystemRandom().sample(list(entries), len(entries))
        labels = ["Modules", "Monitoring", "Reports", "Investigations", "Security"]
        def link(url):
            return f'<a href="{url}">{url.split("/")[-1]}</a>'
        def section(label, body):
            return f"<details><summary>{label}</summary>{body}</details>"
        menu = "".join(section(label, link(url)) for label, url in zip(labels, links[:4]))
        menu += section(labels[-1], section("Events", link(links[4])))
        pages[root] = ("<nav>" + menu + '<details id="unsafe"><summary>Reports</summary>'
                       '<button>Update</button><a href="/delete">Delete</a></details></nav>'
                       '<a href="https://outside.invalid/events">Offsite</a> <a href="/delete">Delete</a>')
        for index, url in enumerate(links):
            children = [root]
            if index + 5 < len(links):
                children.append(links[index+5])
            pages[url] = "<nav>" + " ".join(map(link, children + children)) + "</nav>" + markup(entries[url])
    return pages, keys


CAPTURE = """async () => {
  const nav = await import('/_fixture/navigator.js');
  const channel = await import('/_fixture/channel.js');
  const collector = await import('/_fixture/collector.js');
  let opened = 0;
  const expires = Date.now()+30000;
  for (; opened<channel.MENU_LIMIT; ++opened)
    if (!nav.expandNavigationSection(location.href, expires)) break;
  if (document.querySelector('#unsafe[open]')) throw Error('Unsafe section opened');
  return {opened, survey:nav.inspectConsole(true), content:collector.inspectPage(true,true).content};
}"""

ADVANCE = """async ({queue,index,ordered,links,hints}) => {
  const {readOnlyURL} = await import('/_fixture/navigator.js');
  const {applyReviewHints,orderPending} = await import('/_fixture/channel.js');
  const layouts=Object.fromEntries(queue.slice(0,index+1).map(x=>[x,true]));
  const seen = ordered.filter(url=>links.includes(url));
  for (const url of seen) {
    readOnlyURL(url);
    if (new URL(url).origin===location.origin && !queue.includes(url) && queue.length<20)
      queue.push(url);
  }
  orderPending(queue,index,layouts,seen);
  applyReviewHints(queue,index+1,layouts,hints);
  return queue;
}"""


def investigate(browser, pages, queue):
    context = browser.new_context(viewport=dict(width=2600, height=1300), service_workers="block")
    assets = {"/_fixture/"+name: (EXT/name).read_text() for name in
              ("collector.js", "events.js", "navigator.js", "channel.js")}
    rejected = []

    def intercept(route):
        req = route.request
        url = req.url
        path = "/" + url.split("/", 3)[-1]
        if req.method == "GET" and url in pages:
            return route.fulfill(content_type="text/html", body=(
                "<!doctype html><title>Generated operations</title><h1>Operations</h1>" + pages[url]))
        if req.method == "GET" and path in assets and url in {f"https://desk-{i}.invalid{path}" for i in (0, 1)}:
            return route.fulfill(content_type="text/javascript", body=assets[path])
        rejected.append(req.resource_type)
        return route.abort()

    context.route("**/*", intercept)
    tabs = [context.new_page() for _ in range(2)]
    routes = [[f"https://desk-{i}.invalid/overview"] for i in range(2)]
    room = LocalRoom(uuid4())
    room.queue = queue
    visits = []
    available = set()
    ready = {}
    advice = {}
    prior = []
    try:
        index = 0
        while any(index < len(group) for group in routes):
            for i, tab in enumerate(tabs):
                if index >= len(routes[i]):
                    continue
                url = routes[i][index]
                if index:
                    room.authorize(str(i), url)
                tab.goto(url)
                view = tab.evaluate(CAPTURE)
                ref = str(uuid4())
                digest = sha256(view["content"].encode()).hexdigest()
                orientation = orient(view["survey"], case_id=room.case, evidence_id=ref,
                                     evidence_digest=digest, source_url=url, automatic=True)
                args = dict(lease=str(i), evidence=ref, content=view["content"], digest=digest,
                            when="2026-11-08T12:00:00Z", survey=view["survey"], orientation=orientation)
                plan = room.plan(room.case, prior, **args)
                prior = plan["gaps"]
                orientation["supervision"] = plan
                ordered = room.record(room.case, **args)
                available.add(ref)
                if room.reviews:
                    deadline = time.monotonic() + 125
                    while True:
                        report = room.read(room.case, available)
                        advice = report["device_reviews"]
                        ready.update({role: row["step"] for role, row in advice["results"].items()
                                      if row["state"] == "ready"})
                        if not any(advice[k] for k in ("pending", "inquiry_pending", "challenge_pending", "handoff_pending")):
                            room.pending_routes(str(i))
                            advice = room.read(room.case, available)["device_reviews"]
                            if not advice["challenge_pending"] and not advice["handoff_pending"]:
                                break
                        if time.monotonic() > deadline:
                            raise TimeoutError("Specialist queues did not settle")
                        time.sleep(.1)
                assert all(dest in pages for dest in ordered)
                routes[i] = tab.evaluate(ADVANCE, dict(queue=routes[i], index=index, ordered=ordered,
                                        links=view["survey"]["links"], hints=room.pending_routes(str(i))))
                remaining = routes[i][index+1:]
                visits.append(dict(action=(room.report["incident_brief"] or {}).get("action"),
                                   choices=len(remaining), next_role=module_role(remaining[0]) if remaining else None,
                                   topic=module_role(url), tab=i, page=url.split("/")[-1], expanded=view["opened"],
                                   focus=plan["focus"], lead=plan.get("lead")))
            index += 1
        assert not rejected
        report = room.read(room.case, available)
        report["assignment_status"] = replay_questions(room.case, room.samples, report)
        text = build(room.run_id, room.samples, report, len(visits))
        html = browser_review.render("/case", report, len(visits))
        for entry in report["assignment_status"].values():
            assert entry["summary"] in text and entry["summary"] in html
        if any(row.get("returned") and not row.get("checks") for row in advice.get("followups", [])):
            assert all("Open question." in doc for doc in (text, html))
        for state, reason in (("unlinked", "could not be linked"), ("ambiguous", "Multiple subjects or alerts")):
            if any((row.get("return_review") or {}).get("state") == state and not row.get("checks")
                   for row in advice.get("followups", [])):
                assert all(reason in doc for doc in (text, html))
        if any(row.get("retained") for row in advice.get("followups", [])):
            assert all("Saved evidence on the same subject" in doc for doc in (text, html))
        positions = {s["evidence"]: n for n, s in enumerate(room.samples, 1)}
        delivery = next(iter(report["deliveries"]), {})
        decisions = [dict(record=q["outcome_change"], action=q.get("model_action"),
                          evidence=[positions[r] for r in q["evidence"]])
                     for q in report["event_questions"] if q.get("outcome_change") in
                     ("approval_record", "denial_record", "conflicting_records")]
        return dict(operations=decisions, views=len(visits), missed=len(pages)-len(visits),
                    roles=sorted(role for role,row in report["roles"].items() if has_review(row)),
                    action=(report["incident_brief"] or {}).get("action"), transfer=delivery.get("state"),
                    permission=delivery.get("authority"), opinion=delivery.get("recommendation"),
                    steps=len(delivery.get("operation_link", {}).get("timeline", ())),
                    assignments=[r["summary"] for r in report["assignment_status"].values()],
                    reviews=ready, followups=[dict(
                        {k: row.get(k) for k in ("sender","recipient","step","checks","retained")},
                        sources=[positions[r] for r in row["evidence"]],
                        returned=positions.get(row.get("returned")),
                        linkage=(row.get("return_review") or {}).get("state"))
                                             for row in advice.get("followups", [])],
                    challenges=len(advice.get("challenges", [])), handoffs=len(advice.get("handoffs", [])),
                    inquiries=len(advice.get("inquiries", [])), visits=visits), text, html
    finally:
        room.close()
        context.close()


def check_coverage(result, keys, text, html, queue):
    assert not any(k in text or k in html for k in keys)
    assert not result["missed"] and set(result["roles"]) == hermes_dispatch.ROLES
    visits = result["visits"]
    assert [v["expanded"] for v in visits if v["page"] == "overview"] == [6, 6]
    assert len({(v["tab"], v["page"]) for v in visits}) == len(visits)
    if queue:
        assert all((v["lead"] is None if v["focus"] == "none" else v["lead"] in hermes_dispatch.ROLES)
                   for v in visits)


def negative_controls(browser, queue):
    for field in ("trace", "receipt", "authorization"):
        pages, keys = site("denied", False, field)
        result, text, html = investigate(browser, pages, queue)
        print(json.dumps(dict(separate=field, **result)), flush=True)
        check_coverage(result, keys, text, html, queue)
        if field == "trace":
            assert result["steps"] == 3 and result["permission"] == "denied"
        elif field == "receipt":
            assert result["steps"] == 0 and result["transfer"] != "reported_delivery"
        else:
            assert result["permission"] == "unknown" and result["action"] == "Reconcile sources"


def run(browser, queue):
    for permission, mismatch in (("approved", False), ("denied", True), ("denied", False)):
        pages, keys = site(permission, mismatch)
        result, text, html = investigate(browser, pages, queue)
        print(json.dumps(result), flush=True)
        check_coverage(result, keys, text, html, queue)
        assert result["steps"] == (0 if mismatch else 6)
        assert result["permission"] == ("unknown" if mismatch else permission)
        assert result["action"] == ("Reconcile sources" if mismatch else
                                    "Prompt review" if permission == "denied" else "Verify approved scope")
        if queue:
            assert result["opinion"] == ("reconcile" if mismatch else "escalate" if permission == "denied" else "scope")


def compare(browser, queue, reviewer, condition):
    mismatch = condition == "disputed"
    permission = "approved" if condition == "approved" else "denied"
    administrative = condition in ("access", "overlap", "conflict")
    pages, keys = site(condition if administrative else permission, mismatch)
    expected = {"overlap": ("Prompt review", None), "conflict": ("Reconcile sources", None),
                "access": ("Prompt review", None), "approved": ("Verify approved scope", "scope"),
                "disputed": ("Reconcile sources", "reconcile"),
                "denied": ("Prompt review", "escalate")}[condition]
    variants = {}
    for mode in ("rules", "supervisor", "team"):
        with TemporaryDirectory() as directory, patch.dict(os.environ, {"GABRIEL_DEVICE_QUEUE": ""}):
            service = None
            try:
                if mode == "team":
                    os.environ["GABRIEL_DEVICE_QUEUE"] = directory
                    service = subprocess.Popen([sys.executable, "-B", "tooling/scripts/gabriel_device_review.py",
                                                directory, str(reviewer.resolve(strict=True))])
                selected = None if mode == "rules" else queue
                result, text, html = investigate(browser, pages, selected)
                variants[mode] = result
                print(json.dumps(dict(mode=mode, **result)), flush=True)
                check_coverage(result, keys, text, html, selected)
                assert result["action"] == expected[0] and result["steps"] == (0 if mismatch or administrative else 6)
                if administrative:
                    assert result["transfer"] is None
                if condition in ("overlap", "conflict"):
                    required = {"approval_record": "verify", "denial_record": "escalate"} if condition == "overlap" else {"conflicting_records": "reconcile"}
                    assert {q["record"] for q in result["operations"]} == set(required)
                    assert "Ordering withheld" in text
                    if selected:
                        assert all(q["action"] == required[q["record"]] for q in result["operations"])
                if selected:
                    assert result["opinion"] == expected[1]
            finally:
                if service is not None:
                    service.terminate()
                    service.wait()
    assert set(variants["team"]["reviews"]) == hermes_dispatch.ROLES


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--chromium", type=Path)
    parser.add_argument("--negative", action="store_true")
    parser.add_argument("--model", type=Path)
    parser.add_argument("--compare", type=Path, metavar="REVIEWER")
    parser.add_argument("--condition", choices=("denied", "approved", "disputed", "access", "overlap", "conflict"))
    args = parser.parse_args()
    if args.condition and not args.compare:
        parser.error("--condition requires --compare")
    if args.compare and (not args.model or args.negative):
        parser.error("--compare requires --model and excludes --negative")
    with sync_playwright() as driver, TemporaryDirectory() as root:
        browser = driver.chromium.launch(executable_path=args.chromium, headless=True,
                                         args=["--disable-background-networking", "--host-resolver-rules=MAP * ~NOTFOUND"])
        stop = Event()
        worker = None
        try:
            if args.model:
                device = Device(args.model.resolve(strict=True))
                worker = Thread(target=hermes_dispatch.serve, args=(Path(root), device, stop))
                worker.start()
            exercise = negative_controls if args.negative else run
            if args.compare:
                compare(browser, root, args.compare, args.condition or "denied")
            else:
                exercise(browser, root if args.model else None)
        finally:
            stop.set()
            if worker is not None and worker.is_alive():
                worker.join()
            browser.close()
