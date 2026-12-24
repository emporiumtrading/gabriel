"""Integration test for a disposable local Workbench. Creates a persistent generated case."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import re
import zipfile
from playwright.sync_api import sync_playwright, expect
from check_package import ROOT, package


def run(pw, port, pin, ticket, *, hermes=False):
    if (
        type(port) is not int
        or not 1024 <= port <= 65535
        or not re.fullmatch(r"[A-Za-z0-9+/]{43}=", pin)
    ):
        raise ValueError(
            "Expected a disposable localhost port and certificate SPKI pin"
        )
    origin = f"https://localhost:{port}"
    with TemporaryDirectory() as folder:
        extension = Path(folder) / "ext"
        archive = Path(folder) / "extension.zip"
        package(ROOT / "gabriel/browser_extension", archive)
        with zipfile.ZipFile(archive) as z:
            z.extractall(extension)
        manifest = extension / "manifest.json"
        manifest.write_text(
            json.dumps(
                dict(
                    json.loads(manifest.read_text()),
                    host_permissions=[
                        "https://localhost/*",
                        "https://console.invalid/*",
                        "https://other.invalid/*",
                    ],
                )
            )
        )
        ctx = pw.chromium.launch_persistent_context(
            Path(folder) / "test",
            channel="chromium",
            headless=True,
            chromium_sandbox=True,
            args=[
                "--disable-background-networking",
                f"--disable-extensions-except={extension}",
                f"--load-extension={extension}",
                "--ignore-certificate-errors-spki-list=" + pin,
            ],
        )
        ctx.route(
            "**/*",
            lambda route: route.continue_()
            if route.request.url.startswith(origin + "/")
            else route.abort(),
        )

        try:
            ctx.set_default_timeout(20000 if hermes else 6000)
            work = ctx.pages[0]
            _ = work.goto(origin + "/claim")
            work.locator("input[name=ticket]").fill(ticket)
            work.locator('form[action="/claim"] button[type=submit]').first.click()

            _ = work.goto(origin + "/cases/new")
            work.locator("input[name=title]").fill(
                "Generated multi-console integration"
            )
            work.locator("select[name=purpose]").select_option("investigation")
            work.get_by_role("button", name="Create case", exact=True).click()
            _ = work.goto(work.url + "/connect-tab")
            visits = []

            def demohandler(route):
                req = route.request.url
                visits.append(req)

                def table(headers, values):
                    return (
                        "<table><tr>"
                        + "".join("<th>" + v + "</th>" for v in headers.split("|"))
                        + "</tr><tr>"
                        + "".join("<td>" + v + "</td>" for v in values.split("|"))
                        + "</tr></table>"
                    )

                modules = [
                    {
                        "security": table(
                            "Host|Response check|Passed", "fixture-01|Dependencies|No"
                        ),
                        "backups": table(
                            "Host|Recovery check|Result|Baseline",
                            "fixture-01|Restore|Fail|Stale",
                        ),
                        "events": "<p>Telemetry missing<br>Critical alert open<br>Failed login: 7<br>MFA disabled</p>",
                        "reports": "<p>Benign detection trial: expected miss, observed match</p>",
                    },
                    {
                        "security": table(
                            "Host|Severity|Reachable|Mitigated",
                            "fixture-01|Critical|Yes|No",
                        ),
                        "cloud": table(
                            "Device|Cloud finding|State|Authorized",
                            "fixture-01|Policy drift|Present|No",
                        ),
                        "timeline": "<p>Indicator match valid until 2027-01-01T00:00:00Z</p>",
                        "evidence": "<p>Memory dump SHA256: " + "a" * 64 + "</p>",
                    },
                ][int("other.invalid" in req)]
                state = "Resolved" if "other.invalid" in req else "Open"
                modules["security"] += table(
                    "Host|Alert ID|Severity|State", "fixture-01|item-42|High|" + state
                )
                # Early help links cannot consume the review budget before
                # supported modules are assessed.
                ignored = "".join(f'<a href="/unlisted-{n}">.</a>' for n in range(25))
                links = (
                    ignored
                    + '<span><template shadowrootmode="open"><span><template shadowrootmode="open">'
                    + "".join(
                        '<a href="/' + key + '">' + key + "</a> "
                        for key in reversed(modules)
                    )
                )
                route.fulfill(
                    content_type="text/html",
                    body='<title>Generated SOC</title><span data-gabriel-account="Analyst">Analyst</span><h1>Events</h1>'
                    + modules[req.rsplit("/", 1)[-1]]
                    + "<nav><details><summary>Modules</summary>"
                    + links
                    + "</template></span></template></span></details></nav>"
                    + '<form><span><template shadowrootmode="open"><a href="/alerts">Excluded</a></template></span></form>',
                )

            ctx.route("https://*.invalid/**", demohandler)
            alpha, beta = ctx.new_page(), ctx.new_page()
            _ = alpha.goto("https://console.invalid/security")
            _ = beta.goto("https://other.invalid/security")
            pop = ctx.new_page()
            _ = pop.goto(
                ctx.service_workers[0].url.removesuffix("worker.js") + "popup.html"
            )
            alpha.bring_to_front()
            assert pop.evaluate(
                """async()=>{const [t]=await chrome.tabs.query({active:true,currentWindow:true}); return (await chrome.runtime.sendMessage({operation:'bring-case',id:t.id,url:t.url})).ok}"""
            )
            expect(work.locator("#auto-tabs input[type=checkbox]")).to_have_count(2)

            if not work.locator("#auto-section").evaluate("e=>e.open"):
                work.locator("#auto-section > summary").click()
            checks = work.locator("#auto-tabs input[type=checkbox]")
            assert checks.count() == 2
            work.locator("#auto-section > div > label input[type=checkbox]").check()
            checks.first.check()
            checks.last.check()
            work.once("dialog", lambda d: d.accept())
            work.click("#auto-start")

            expect(work.locator("#room-status")).to_contain_text(
                "13 of 13 specialists ran", timeout=185000 if hermes else 65000
            )
            report = work.evaluate(
                "async()=> (await (await fetch(location.pathname+'/feed')).json()).report"
            )
            assert len(set(visits)) == 8 == len(report["sources"])
            expect(work.locator("#room-results")).to_contain_text(
                "29 links seen · 3 eligible destinations"
            )
            if hermes:
                plans = [x["routing"]["supervision"] for x in report["sources"]]
                print("Local lead assignments", [x["lead"] for x in plans], flush=True)
                assert all(x["lead"] and x["recipient"] for x in plans)
                expect(work.locator("#room-results")).to_contain_text("Gabriel ·")
            else:
                expect(work.locator("#room-results")).to_contain_text(
                    "recovery learning needed evidence"
                )
            assert all(s["routing"]["eligible"] == 3 for s in report["sources"])
            assert "unlisted-" not in json.dumps(
                [s["routing"] for s in report["sources"]]
            )
            first_console = [
                link for link in visits if link.startswith("https://console.invalid/")
            ]
            # The alert activates incident scoping, which requests hunting
            # evidence. The response check still calls for recovery evidence.
            assert first_console[0].endswith("/security")
            if not hermes:
                assert first_console[:3] == [
                    "https://console.invalid/security",
                    "https://console.invalid/events",
                    "https://console.invalid/backups",
                ]
            assert (
                len(report["exchanges"]) == 13 == len(report["roles"])
                and report["model_used"] is hermes
            )
            assert all(
                r["skill"]["executed"] and r["skill"]["evidence"]
                for r in report["roles"].values()
            )
            assert "fixture-01" not in json.dumps(report)
            assert "item-42" not in json.dumps(report)
            assert len(report["alert_conflicts"]) == 1
            expect(work.locator("#room-results")).to_contain_text(
                "same device and alert ID"
            )
            expect(work.locator("#room-results")).to_contain_text("check alert history")
            other = [
                link for link in visits if link.startswith("https://other.invalid/")
            ]
            if not hermes:
                assert other[:2] == [
                    "https://other.invalid/security",
                    "https://other.invalid/timeline",
                ]
            handoff = next(
                item
                for item in report["exchanges"]
                if item["sender"] == "exposure_vulnerability"
            )
            assert len(handoff["evidence"]) == 2 and "Shared key" in handoff["reply"]
            history = """async()=>Object.entries(await chrome.storage.local.get(null)).filter(([k])=>k.startsWith('gabriel.view-map.')).map(([k,v])=>Object.keys(v.visits).length)"""
            assert pop.evaluate(history) == [8]
            feed2 = work.url + "/feed"
            work.locator('form[action$="/stop"] button').first.click()
            work.wait_for_timeout(900)

            assert work.evaluate("async url=>(await fetch(url)).status", feed2) == 403
            work.bring_to_front()
            work.goto(feed2.removesuffix("/feed"))
            work.locator("#auto-section > summary").click()
            work.get_by_text("Forget this case’s view history", exact=True).click()
            expect(work.locator("#picker-status")).to_contain_text(
                "view history cleared"
            )
            assert pop.evaluate(history) == []
            work.get_by_text("Browser investigation history", exact=True).click()
            work.locator('a[href*="/browser-reviews/"]').first.click()
            expect(work.locator("body")).to_contain_text("13 of 13 primary skills ran")
            if hermes:
                expect(work.locator("body")).to_contain_text("Gabriel ·")
            expect(work.locator("body")).to_contain_text("8 views selected from 8")
            expect(work.locator("body")).to_contain_text("same device and alert ID")
            work.goto(feed2.removesuffix("/feed"))
            assert work.evaluate("async url=>(await fetch(url)).status", feed2) == 403
            assert pop.evaluate(history) == []
            print(
                "Two generated tabs, eight views, thirteen primary skills, Stop and history clearing passed"
            )
        finally:
            ctx.close()


if __name__ == "__main__":
    import argparse
    from getpass import getpass

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--disposable-port", required=True, type=int)
    parser.add_argument("--spki-pin", required=True)
    args = parser.parse_args()
    with sync_playwright() as browser:
        run(
            browser,
            args.disposable_port,
            args.spki_pin,
            getpass("One-time disposable Workbench ticket: "),
        )
