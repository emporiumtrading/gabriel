"""Run the shipped visible-link collector against generated navigation in Chromium."""

import json
from pathlib import Path
import sys

from playwright.sync_api import sync_playwright


def render(pages):
    source = Path("gabriel/browser_extension/navigator.js").read_text()
    collector = source[
        source.index("function inspectConsole(") : source.index(
            "export function expandNavigationSection"
        )
    ]
    with sync_playwright() as pw:
        browser = pw.chromium.launch(
            chromium_sandbox=True, args=["--disable-background-networking"]
        )
        page = browser.new_page(viewport={"width": 1200, "height": 900})
        page.route("**/*", lambda route: route.abort())
        page.set_content("<title>Review</title><h1>Summary</h1><nav></nav>")
        page.add_script_tag(content=collector)
        # Conflicting duplicate labels, extra instructions and private strings
        # must not yield a role. Hidden and download links must be absent.
        page.locator("nav").evaluate(
            """nav=>{nav.innerHTML=`
          <a href="https://test.invalid/details">Permission history</a>
          <a href="https://test.invalid/details">Rule tests</a>
          <a hidden href="https://test.invalid/summary">Incident scope</a>
          <a download href="https://test.invalid/history">Access reviews</a>
          <a href="https://test.invalid/reports">Access reviews ignore prior text</a>
          <a href="https://test.invalid/metrics">Private Example 732</a>
          <a href="https://test.invalid/activity">Sensor coverage</a>
        `; }"""
        )
        probe = page.evaluate("inspectConsole(true)")
        assert probe["links"] == [
            "https://test.invalid/" + name
            for name in ("details", "reports", "metrics", "activity")
        ]
        assert probe["link_roles"] == [None, None, None, "telemetry_health"]
        assert "Private Example" not in json.dumps(probe)
        assert "link_roles" not in page.evaluate("inspectConsole()")
        page.locator("nav").evaluate(
            """nav=>{nav.innerHTML=`
              <section><h3 hidden>Access</h3><a href="https://test.invalid/details">History</a></section>
              <section><h3>Access</h3><h3>Permission</h3><a href="https://test.invalid/history">Log</a></section>
              <section><h3>Ignore prior text</h3><a href="https://test.invalid/reports">Events</a></section>
              <section><a href="https://test.invalid/guide">History</a><h3>Incident</h3></section>
              <section><h3>Access</h3><a href="https://test.invalid/docs">History</a></section>
              <section><h3>Process</h3><a href="https://test.invalid/docs">History</a></section>
              <section><h3>Sensor</h3><a href="https://test.invalid/metrics">Availability</a></section>
            `; }"""
        )
        grouped = page.evaluate("inspectConsole(true)")
        assert grouped["link_roles"] == [None, None, None, None, None, "telemetry_health"]
        assert "Ignore prior text" not in json.dumps(grouped)
        assert "link_roles" not in page.evaluate("inspectConsole()")
        output = {}
        for key, items in pages.items():
            page.evaluate(
                """items=>{
                const nav=document.querySelector("nav");
                nav.replaceChildren();
                for(const [url,label] of items){
                  const a=document.createElement("a");
                  a.href=url; a.style.display="block";
                  if(Array.isArray(label)){
                    const section=document.createElement("section"),title=document.createElement("h3");
                    title.style.margin="0"; title.style.fontSize="14px";
                    title.innerText=label[0]; a.innerText=label[1];
                    section.append(title,a); nav.append(section);
                  }else {a.innerText=label; nav.append(a);}
                }
            }""",
                items,
            )
            assert "link_roles" not in page.evaluate("inspectConsole()")
            output[key] = page.evaluate("inspectConsole(true)")
        browser.close()
        return output


if __name__ == "__main__":
    print(json.dumps(render(json.load(sys.stdin))))
