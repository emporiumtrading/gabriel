"""Run the shipped activity script in a fresh headless Chromium profile with synthetic data."""
import argparse
import ast
import json
from pathlib import Path
from playwright.sync_api import sync_playwright
from console_layouts import exercise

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
  if (calls === 5) throw new TypeError('Synthetic network interruption');
  if (calls === 6) { data.runs.pop(); data.runs[0].state = 'resumed'; }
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
  button.click(); await wait(150);
  verify(button.getAttribute('aria-pressed') === 'false');
  verify(document.querySelector('[data-run-state]').textContent === 'delegating');
  window.dispatchEvent(new Event('online'));
  await wait(3500); verify(calls === 5 && document.activeElement === button);
  button.click(); await wait(150);
  verify(calls === 6 && document.querySelector('[data-run-state]').textContent === 'resumed');
  button.click();
  document.body.dataset.result = 'passed';
})().catch(() => document.body.dataset.result = 'failed');
</script>"""


def activity_load(page, script, style):
    """Time synthetic response to two animation frames, including layout under load."""
    page.set_content(PAGE.split('<script>')[0].replace("script-src 'unsafe-inline'",
                     "script-src 'unsafe-inline'; style-src 'unsafe-inline'") +
                     '<style>' + style + '</style><script>' + script + '</script>')
    return page.evaluate(r"""async () => {
        const base = document.querySelector('[data-run]');
        const button = document.getElementById('live-updates');
        const roles = Array.from({length:13}, (_,i) => 'role' + i);
        const rows = Array.from({length:32}, (_,i) => {
            const id = '11111111-1111-1111-1111-' + String(i).padStart(12,'0');
            const card = base.cloneNode(true);
            card.id = 'run-' + id;
            const cell = card.querySelector('[data-specialist]');
            for (const role of roles) {
                const copy = cell.cloneNode(true);
                copy.dataset.specialist = role;
                cell.before(copy, ' ');
            }
            cell.remove();
            base.before(card);
            return {id, state:'delegating', updated_at:'2026-01-01T00:00:00Z',
                    specialists:{}, report_evidence_id:null};
        });
        base.remove();
        const samples = [];
        const frame = () => new Promise(resolve => requestAnimationFrame(resolve));
        button.focus();
        const css = getComputedStyle(button);
        const luminance = color => color.match(/[0-9]+/g).slice(0,3).map(Number)
            .map(c => c/255).map(c => c <= .04045 ? c/12.92 : ((c+.055)/1.055)**2.4)
            .reduce((sum,x,i) => sum+x*[.2126,.7152,.0722][i],0);
        const stops = css.backgroundImage.match(/rgb\([^)]+\)/g);
        if (!stops || stops.length !== 2) throw Error('review changed gradient');
        const contrast = Math.min(...stops.map(luminance).map(bg=>(bg+.05)/(luminance(css.color)+.05)));
        if (contrast < 4.5 || !button.textContent.trim()) throw Error('button contrast or name');
        for (let n=0; n<20; n++) {
            const state = n%2 ? 'running' : 'waiting';
            for (const row of rows) row.specialists = Object.fromEntries(roles.map(k=>[k,state]));
            const blob = JSON.stringify({runs:rows, checked_at:rows[0].updated_at});
            window.fetch = async () => new Response(blob,{headers:{'Content-Type':'application/json'}});
            const start = performance.now();
            button.click();
            await frame(); await frame();
            const cells = [...document.querySelectorAll('[data-specialist]')];
            if (cells.length !== 416 || cells.some(c=>c.textContent!==state) ||
                document.activeElement !== button || document.documentElement.scrollWidth > innerWidth ||
                button.getAttribute('aria-pressed') !== 'true') throw Error('activity update');
            samples.push(performance.now()-start);
            button.click();
        }
        samples.sort((a,b)=>a-b);
        return {width:innerWidth, cells:416, trials:samples.length,
                two_frame_p95_ms:samples[18], button_contrast:contrast};
    }""")


def run(browser):
    tree = ast.parse((ROOT / 'gabriel/identity/workbench.py').read_text(encoding='utf-8'))
    script = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                  and getattr(n.targets[0], 'id', None) == 'ACTIVITY_SCRIPT')
    style = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
                 and getattr(n.targets[0], 'id', None) == 'STYLE')
    with sync_playwright() as driver:
        browser = browser or Path(driver.chromium.executable_path)
        instance = driver.chromium.launch(executable_path=str(browser), headless=True,
            chromium_sandbox=True, args=['--disable-background-networking'])
        try:
            page = instance.new_page(offline=True)
            page.set_content(PAGE.replace('ACTIVITY_CODE', script))
            page.keyboard.press('Tab')
            page.keyboard.press('Space')
            page.locator('body[data-result]').wait_for(state='attached', timeout=25000)
            loads = [activity_load(instance.new_page(offline=True, reduced_motion='reduce',
                        viewport=dict(width=width, height=900)), script, style) for width in (390, 1280)]
            return dict(consoles=exercise(instance, ROOT), activity_load=loads, browser=browser.name, version=instance.version,
                        generated_activity=page.locator('body').get_attribute('data-result') == 'passed',
                        native_extension_tested=False)
        finally:
            instance.close()


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('browser', type=Path, nargs='?', help='Defaults to the installed Playwright Chromium')
    args = parser.parse_args()
    result = run(args.browser.resolve(strict=True) if args.browser else None)
    print(json.dumps(result))
    raise SystemExit(0 if result['generated_activity'] else 1)
