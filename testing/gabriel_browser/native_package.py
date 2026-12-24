"""Load the reviewed ZIP in an isolated native Chromium profile, twice."""
from pathlib import Path
from tempfile import TemporaryDirectory
import json
import platform
import zipfile

from playwright.sync_api import sync_playwright, expect
from check_package import ROOT, package, check


def run():
    receipt = check()
    with TemporaryDirectory(prefix='Gabriel native ') as temp, sync_playwright() as driver:
        path = Path(temp)
        archive = path / 'build.zip'
        extension = path / 'reviewed extension'
        if package(ROOT / 'gabriel/browser_extension', archive)['sha256'] != receipt['sha256']:
            raise RuntimeError('source changed during packaging')
        with zipfile.ZipFile(archive) as bundle:
            bundle.extractall(extension)
        for attempt in range(2):
            context = driver.chromium.launch_persistent_context(
                path / 'fresh profile', channel='chromium', headless=True, chromium_sandbox=True,
                args=['--disable-background-networking', f'--disable-extensions-except={extension}', f'--load-extension={extension}'])
            try:
                if not attempt:
                    worker = next(iter(context.service_workers), None) or context.wait_for_event('serviceworker', timeout=8000)
                if not worker.url.startswith('chrome-extension://') or not worker.url.endswith('/worker.js'):
                    raise RuntimeError('extension worker missing')
                context.set_offline(True)
                page = context.new_page()
                page.goto(worker.url.removesuffix('worker.js') + 'popup.html')
                expect(page.locator('body')).to_have_attribute('data-gabriel-ready', 'true')
                if page.evaluate('chrome.runtime.getManifest().version') != receipt['version']:
                    raise RuntimeError('wrong package')
                state = page.evaluate("chrome.runtime.sendMessage({operation:'state'})")
                if not state['ok'] or state['result']['channels']:
                    raise RuntimeError('unexpected consent or pairing')
                expect(page.locator('#approved')).not_to_be_checked()
                expect(page.locator('#preview-text')).to_have_value('')
                page.locator('summary').click()
                page.locator('#share').click()
                expect(page.locator('#message')).to_have_text('Select a page first.')
                if not attempt:
                    page.locator('#approved').check()
                    page.locator('#preview-text').fill('Generated local text')
            finally:
                context.close()
    print(json.dumps(dict(host=platform.system(), sha256=receipt['sha256'], launches=2,
                          unpaired_share_denied=True, restored_approval=False)))


if __name__ == '__main__':
    run()
