"""Isolated, synthetic browser test of the picker UI. No user profile or live site."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import zipfile
from playwright.sync_api import sync_playwright, expect
from check_package import ROOT, package

CASE = "11111111-2222-3333-4444-555555555555"
WORK = "https://localhost:52475/cases/" + CASE + "/connect-tab"
SOURCE = "https://console.invalid/alerts"
TICKET = "gbc1_" + "a" * 43


def run(automatic=False):
    with TemporaryDirectory() as tmp, sync_playwright() as pw:
        ext = Path(tmp) / "extension"
        archive = Path(tmp) / "extension.zip"
        package(ROOT / "gabriel/browser_extension", archive)
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(ext)
        # Only the throwaway fixture can load test hosts without native permission dialogs.
        manifest = ext / "manifest.json"
        data = json.loads(manifest.read_text())
        data["host_permissions"] = [
            "https://localhost/*",
            "https://console.invalid/*",
            "https://other.invalid/*",
        ]
        manifest.write_text(json.dumps(data))
        ctx = pw.chromium.launch_persistent_context(
            Path(tmp) / "test",
            channel="chromium",
            headless=True,
            chromium_sandbox=True,
            args=[
                "--disable-background-networking",
                f"--disable-extensions-except={ext}",
                f"--load-extension={ext}",
            ],
        )
        try:
            worker = next(iter(ctx.service_workers), None) or ctx.wait_for_event(
                "serviceworker", timeout=8000
            )
            ctx.set_default_timeout(5000)
            calls = []
            visits = []
            changed = False
            expiry = "2099-01-01T00:00:00Z"
            consoles = ["https://console.invalid", "https://other.invalid"]

            def handler(route):
                req = route.request
                if automatic and req.url.startswith(tuple(consoles)):
                    visits.append(req.url)
                    return route.fulfill(
                        content_type="text/html",
                        body='<title>Generated SOC</title><span data-gabriel-account="Analyst">Analyst</span><h1>Events</h1><p>Host: fixture-01</p>'
                        + (
                            "<p>Failed login: 7</p>"
                            if changed and req.url == consoles[0] + "/security"
                            else ""
                        )
                        + "<table><tr><th>Alert ID</th><th>Severity</th><th>Status</th></tr><tr><td>A-1</td><td><span>High</span></td><td><strong>Open</strong></td></tr><tr><td>A-2</td><td hidden>PRIVATE</td><td>Resolved</td></tr></table>"
                        + '<div role="grid"><div role="row"><span role="columnheader">Log source</span> <span role="columnheader">Coverage</span></div><div role="row"><span role="gridcell">Endpoint</span> <span role="gridcell">Stale</span></div></div>'
                        + '<nav><details><summary>Modules</summary><a href="/alerts">Alerts</a></details>'
                        + '<details><summary>Settings</summary><a href="/devices">PRIVATE</a></details>'
                        + '<details><summary>Reports</summary><button>Change</button><a href="/reports">PRIVATE</a></details></nav>'
                        + '<a href="/delete">Delete</a><form>PRIVATE</form>',
                    )
                if automatic and req.url == WORK + "/feed":
                    return route.fulfill(
                        json=dict(
                            tabs=[
                                dict(
                                    id=str(i), current=True, captures=2, expires=expiry
                                )
                                for i in range(2)
                            ],
                            report=dict(
                                revision=4,
                                sources=[
                                    dict(
                                        tab="1",
                                        platform="Generated",
                                        when="12:00",
                                        capabilities=["alerts"],
                                        leads=["authentication"],
                                        counts=[["4625", 7]],
                                        links=1,
                                        evidence=CASE,
                                    )
                                ],
                                roles={
                                    "alert_triage": dict(
                                        skill=dict(name="review_alert", executed=True, evidence=[CASE], metrics={}, status="review"),
                                        finding="Reported alert",
                                        challenge="Check source",
                                        confidence="unqualified",
                                        priority="review",
                                        evidence=[CASE],
                                    )
                                },
                                exchanges=[
                                    dict(
                                        sender="alert_triage",
                                        recipient="incident_scoping",
                                        finding="Reported alert",
                                        reply="Check source",
                                        evidence=[CASE],
                                    )
                                ],
                                correlations=[
                                    dict(
                                        distinct_sites=2,
                                        challenge="Verify alert IDs",
                                        evidence=[CASE],
                                    )
                                ],
                            ),
                        )
                    )
                if req.url == SOURCE:
                    return route.fulfill(
                        content_type="text/html",
                        body="<title>Generated alerts</title><p>Sign-in denied</p><form>PRIVATE</form>",
                    )
                if req.url == WORK:
                    if automatic and calls.count("claim") == 2 and "stop" not in calls:
                        return route.fulfill(
                            content_type="text/html",
                            body='<form action="/cases/11111111-2222-3333-4444-555555555555/connect-tab/stop" method="post"><button>Stop</button></form><section id="local-room"><p id="room-status"></p><div id="room-results"></div></section>',
                        )
                    if "claim" in calls and "stop" not in calls:
                        ui = '<section id="gabriel-review"><button id="picker-preview" disabled>Preview</button><div id="picker-review" hidden><textarea id="picker-text"></textarea><button id="picker-save">Save</button></div></section>'
                    else:
                        ui = f'<section id="gabriel-picker"><fieldset id="picker-fields" disabled><select id="picker-browser"><option value="chrome">Chrome</option></select><select id="picker-source"></select><button id="picker-connect">Connect</button><button id="picker-refresh">Refresh</button></fieldset></section><form action="/cases/{CASE}/connect-tab/start"><input name="csrf" value="testing"></form>'
                    if automatic:
                        ui += '<div id="auto-section" data-view-memory="allowed"><div id="auto-tabs"></div><button id="auto-start" disabled>Start</button></div>'
                    return route.fulfill(
                        content_type="text/html", body='<p id="picker-status"></p>' + ui
                    )
                if (
                    req.url.startswith("https://localhost:52475/")
                    and req.method == "POST"
                ):
                    op = req.url.rsplit("/", 1)[1]
                    calls.append(op)
                    if op in ("start", "additional"):
                        return route.fulfill(body="<code>" + TICKET + "</code>")
                    if op in ("approve", "investigate"):
                        assert "picker_ticket=" + TICKET in req.post_data
                        return route.fulfill(body="OK")
                    result = {}
                    if op == "claim":
                        result = dict(
                            token="gbp1_" + "a" * 43,
                            context=req.post_data_json["context"],
                            case_id=CASE,
                            lease_id="test",
                            expires_at="2099-01-01T00:00:00Z",
                            sharing_approved=True,
                        )
                    if automatic:
                        if op == "claim":
                            result.update(
                                lease_id=str(calls.count("claim")),
                                organization_id="fixture",
                                scheduled_review_enabled=True,
                                discovery_enabled=True,
                                local_investigation=True,
                                view_memory_allowed=True,
                                ai_review_enabled=False,
                            )
                        if op == "navigation-plan":
                            result = dict(
                                id="plan",
                                contract_version="operator-discovered-readonly-v1",
                                max_moves=20,
                                destinations=[
                                    req.post_data_json["context"]["page_url"]
                                ],
                                sharing_approved=True,
                                expires_at=expiry,
                            )
                        if op == "navigation-prepare":
                            data = req.post_data_json
                            result = dict(
                                state="prepared",
                                id="move",
                                expires_at=expiry,
                                source_context=data["context"],
                                destination_url=data["destination_url"],
                            )
                        if op == "navigation-complete":
                            result = dict(
                                current=True, context=req.post_data_json["context"]
                            )
                        if op == "observe":
                            observed = req.post_data_json["content"]
                            assert "PRIVATE" not in observed and "Alerts" in observed
                            assert (
                                "\t\tAlert ID\tSeverity\tStatus\n\tA-1\tHigh\tOpen"
                                in observed
                            ), repr(observed)
                            assert (
                                "\t\tLog source\tCoverage\n\tEndpoint\tStale"
                                in observed
                            ), repr(observed)
                            assert "\tA-2\tResolved" not in observed
                            result = dict(
                                observation_id=str(len(calls)), evidence_id="fixture"
                            )
                        if op == "orientation-review":
                            links = req.post_data_json["snapshot"]["links"]
                            result = dict(
                                investigation_views=[
                                    req.post_data_json["context"]["page_url"]
                                ]
                                + [url for url in links if url.endswith("/alerts")],
                                reported_page_candidates=["alerts"],
                            )
                        return route.fulfill(json={"status": "ok", "result": result})
                    if op == "observe":
                        assert req.post_data_json["content"] == "Redacted"
                    return route.fulfill(json={"status": "ok", "result": result})
                route.abort()

            ctx.route("**/*", handler)
            work = ctx.new_page()
            work.goto(WORK)
            source = ctx.new_page()
            if automatic:
                source.goto(consoles[0] + "/security")
                other = ctx.new_page()
                other.goto(consoles[1] + "/security")
            else:
                source.goto(SOURCE)
            # Simulate the popup request in a fixture page using the packaged popup.
            popup = ctx.new_page()
            popup.goto(worker.url.removesuffix("worker.js") + "popup.html")
            source.bring_to_front()
            assert popup.evaluate(
                """async()=>{const [t]=await chrome.tabs.query({active:true,currentWindow:true});
                return (await chrome.runtime.sendMessage({operation:'bring-case',id:t.id,url:t.url})).ok}"""
            )
            expect(work.locator("#picker-source")).not_to_have_value("")
            if automatic:
                checks = work.locator("#auto-tabs input[type=checkbox]")
                expect(checks).to_have_count(2)
                expect(work.locator("#auto-start")).to_be_disabled()
                memory = work.locator(
                    "#auto-section > div > label input[type=checkbox]"
                )
                expect(memory).not_to_be_checked()
                memory.check()
                checks.first.check()
                checks.last.check()
                work.once("dialog", lambda d: d.dismiss())
                work.click("#auto-start")
                assert not calls
                for tab in (source, other):
                    assert tab.locator("details[open]").count() == 0
                work.once("dialog", lambda d: d.accept())
                work.click("#auto-start")
                try:
                    expect(work.locator("#room-status")).to_contain_text(
                        "2 of 2 connections current"
                    )
                except AssertionError:
                    print(calls, visits, work.locator("body").inner_text()[:350])
                    raise
                expect(work.locator("#room-status")).to_contain_text("1 of 1 specialists ran evidence-linked skills")
                expect(work.locator("#room-results summary")).to_contain_text("1 skill ran")
                assert (
                    calls.count("observe") == calls.count("orientation-review") == 4
                    and "ai-review" not in calls
                )
                for tab in (source, other):
                    assert tab.locator("details[open] > summary").all_inner_texts() == [
                        "Modules"
                    ]
                assert sorted(visits) == sorted(
                    x + y for x in consoles for y in ("/security", "/alerts")
                ), visits
                expect(work.locator("#room-results")).to_contain_text(
                    "Verify alert IDs"
                )
                expect(work.locator("#room-results")).to_contain_text("Code 4625 × 7")
                expect(work.locator("#room-results a").first).to_have_attribute(
                    "href", "/cases/" + CASE + "/evidence/" + CASE
                )
                work.locator("#room-results summary").click()
                expect(work.locator("#room-results details")).to_contain_text(
                    "Confidence: unqualified"
                )
                changed = True

                def tick():
                    worker.evaluate(
                        """() => chrome.alarms.create('gabriel-review',{when:Date.now()+100})"""
                    )

                tick()
                for _ in range(100):
                    work.wait_for_timeout(100)
                    if (
                        calls.count("navigation-complete") == 6
                        and calls.count("orientation-review") == 5
                    ):
                        break
                assert (
                    calls.count("navigation-complete") == 6
                    and calls.count("observe") == 5
                ), calls
                work.click('button:text("Stop")')
                for _ in range(50):
                    if calls.count("disconnect") == 2:
                        break
                    work.wait_for_timeout(100)
                assert calls.count("disconnect") == 2 and "stop" in calls, calls
                history = """async()=>Object.entries(await chrome.storage.local.get(null)).filter(([k])=>k.startsWith('gabriel.view-map.'))"""
                saved = worker.evaluate(history)
                assert len(saved) == 1 and len(saved[0][1]["visits"]) == 4
                assert not any(
                    s in json.dumps(saved)
                    for s in (
                        "Analyst",
                        "fixture",
                        "/alerts",
                        "https://",
                        CASE,
                        "PRIVATE",
                    )
                )
                work.bring_to_front()
                work.goto(WORK)
                work.get_by_text("Forget this case’s view history", exact=True).click()
                expect(work.locator("#picker-status")).to_contain_text(
                    "view history cleared"
                )
                assert worker.evaluate(history) == []
                source.evaluate(
                    "document.body.append('Critical alert open AFTER-STOP')"
                )
                source.locator("details").first.evaluate("n=>n.open=false")
                before = list(visits)
                tick()
                work.wait_for_timeout(600)
                assert visits == before
                assert source.locator("details[open]").count() == 0
                assert calls.count("observe") == 5 and "ai-review" not in calls
                assert not any("delete" in url for url in visits)
                print(
                    "Automatic UI passed: two tabs, four first views, one changed capture, three duplicates skipped, both disconnected"
                )
                return
            work.once("dialog", lambda d: d.dismiss())
            work.click("#picker-connect")
            assert not calls
            work.once("dialog", lambda d: d.accept())
            work.click("#picker-connect")
            expect(work.locator("#picker-preview")).to_be_enabled()
            assert calls == ["start", "workbench-offer", "approve", "claim"], calls
            work.click("#picker-preview")
            expect(work.locator("#picker-text")).to_have_value("Sign-in denied")
            assert "observe" not in calls
            work.fill("#picker-text", "Redacted")
            with work.expect_navigation(url=WORK):
                work.click("#picker-save")
            expect(work.locator("#picker-review")).to_be_hidden()
            work.wait_for_load_state()
            assert calls.count("observe") == 1, calls
            print("Synthetic picker passed", calls)
        finally:
            ctx.close()


if __name__ == "__main__":
    run()
    run(True)
