"""Run the shipped activity script in a fresh headless Chromium profile with synthetic data."""
import argparse
import ast
import json
from pathlib import Path
from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parents[2]
PAGE = r"""<!doctype html><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'">
<button id="live-updates" aria-pressed="false" hidden>Live updates</button>
<p id="live-updates-status" role="status"></p><p id="live-updates-checked"></p>
<div id="live-updates-results"><section data-run id="run-11111111-1111-1111-1111-111111111111">
<span data-run-state>queued</span><time data-run-time></time>
<span data-specialist="alert_triage">waiting</span>
<p hidden><a data-saved-report>Report</a></p></section></div>
<script>
let calls = 0, suspended = false, pending;
Object.defineProperty(document, 'hidden', {get: () => suspended});
const data = {checked_at: '2026-01-01T00:00:00Z', runs: [{
  id: '11111111-1111-1111-1111-111111111111', state:'delegating',
  updated_at:'2026-01-01T00:00:00Z', specialists:{alert_triage:'running'},
  report_evidence_id:'22222222-2222-2222-2222-222222222222'}]};
window.fetch = async (url, options) => {
  calls++;
  if (!url.endsWith('/status') || options.cache !== 'no-store') throw Error();
  if (calls === 2) return new Promise(resolve => {pending = options.signal;});
  if (calls === 3) data.runs[0].report_evidence_id = null;
  if (calls === 4) {
    data.runs[0].state = 'bad snapshot';
    data.runs.push({...data.runs[0]});
  }
  return new Response(JSON.stringify(data), {headers:{'Content-Type':'application/json'}});
};
</script><script>ACTIVITY_CODE</script><script>
const verify = value => { if (!value) throw Error('activity regression'); };
const wait = ms => new Promise(resolve => setTimeout(resolve, ms));
(async () => {
  const button = document.getElementById('live-updates');
  const report = document.querySelector('[data-saved-report]');
  verify(!button.hidden && calls === 0);
  while (calls === 0) await wait(20);
  await wait(150);
  verify(document.activeElement === button && report.hasAttribute('href'));
  verify(document.querySelector('[data-specialist]').textContent === 'running');
  verify(document.querySelector('[role=status]').textContent.includes('Run updates'));
  await wait(3100);
  verify(calls === 2);
  suspended = true; document.dispatchEvent(new Event('visibilitychange'));
  verify(pending.aborted);
  await wait(3100); verify(calls === 2);
  suspended = false; document.dispatchEvent(new Event('visibilitychange'));
  await wait(150); verify(calls === 3 && !report.hasAttribute('href') && report.parentElement.hidden);
  await wait(3100);
  verify(calls === 4 && document.querySelector('[data-run-state]').textContent === 'delegating');
  verify(button.getAttribute('aria-pressed') === 'false');
  verify(document.querySelector('[role=status]').textContent.includes('Could not verify'));
  button.click(); button.click();
  await wait(3500); verify(calls === 5 && document.activeElement === button);
  document.body.dataset.result = 'passed';
})().catch(() => document.body.dataset.result = 'failed');
</script>"""


def run(browser):
    tree = ast.parse((ROOT / 'gabriel/identity/workbench.py').read_text())
    script = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                  and getattr(n.targets[0], 'id', None) == 'ACTIVITY_SCRIPT')
    with sync_playwright() as driver:
        instance = driver.chromium.launch(executable_path=str(browser), headless=True,
            chromium_sandbox=True, args=['--disable-background-networking'])
        try:
            page = instance.new_page(offline=True)
            page.set_content(PAGE.replace('ACTIVITY_CODE', script))
            page.keyboard.press('Tab')
            page.keyboard.press('Space')
            page.locator('body[data-result]').wait_for(state='attached', timeout=25000)
            return dict(browser=browser.name, version=instance.version,
                        generated_activity=page.locator('body').get_attribute('data-result') == 'passed',
                        native_extension_tested=False)
        finally:
            instance.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('browser', type=Path)
    args = parser.parse_args()
    result = run(args.browser.resolve(strict=True))
    print(json.dumps(result))
    raise SystemExit(0 if result['generated_activity'] else 1)
