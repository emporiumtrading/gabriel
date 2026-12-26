"""Compare actual generated workbench responses, changing only presentation CSS.

The browser renders both versions in an isolated offline profile. Screenshots
are held in memory and reduced to pixel counts; no images or page text are saved.
"""
from base64 import b64encode
from hashlib import sha256
from playwright.sync_api import sync_playwright

SCREENS = ("Chat with Gabriel", "Connect a browser tab", "Operations overview", "Case detail")
WIDTHS = (390, 1280)


def compare_styles(browser, pages, baseline, candidate):
    if baseline == candidate:
        return {"status": "same CSS", "comparisons": []}
    records = []
    with sync_playwright() as driver:
        instance = driver.chromium.launch(executable_path=str(browser), chromium_sandbox=True,
                                          headless=True, args=["--disable-background-networking"])
        try:
            for screen in SCREENS:
                matches = sorted((k, html) for k, html in pages.items() if k.split("/")[0] == screen)
                if not matches:
                    raise ValueError("missing generated visual comparison screen: " + screen)
                # Prefer a state with actionable form controls.
                _, html = max(matches, key=lambda item: (item[1].count("<textarea") +
                                                         item[1].count("<input"), len(item[1])))
                if html.count(candidate) != 1:
                    raise ValueError("actual rendered CSS differs from selected candidate")
                for width in WIDTHS:
                    page = instance.new_page(offline=True, reduced_motion="reduce",
                                             viewport={"width": width, "height": 900})
                    try:
                        shots = []
                        for markup in (html.replace(candidate, baseline, 1), html):
                            page.set_content(markup)
                            page.evaluate("document.fonts.ready")
                            shots.append(page.screenshot(animations="disabled", caret="hide"))
                        page.set_content("<html><body></body></html>")
                        delta = page.evaluate("""async shots=>{
                            const rgba = async encoded=>{
                                const image=new Image();
                                image.src='data:image/png;base64,'+encoded;
                                await image.decode();
                                const canvas=document.createElement('canvas');
                                canvas.width=image.naturalWidth; canvas.height=image.naturalHeight;
                                const ctx=canvas.getContext('2d');
                                ctx.drawImage(image,0,0);
                                return ctx.getImageData(0,0,canvas.width,canvas.height).data;
                            };
                            const [a,b]=await Promise.all(shots.map(rgba));
                            if (a.length!==b.length) throw new Error('image sizes differ');
                            let changed=0;
                            for(let i=0;i<a.length;i+=4)
                                if(a[i]!==b[i]||a[i+1]!==b[i+1]||a[i+2]!==b[i+2]||a[i+3]!==b[i+3]) changed++;
                            return {changed_pixels:changed,total_pixels:a.length/4};
                        }""", [b64encode(image).decode() for image in shots])
                        records.append({"screen": screen, "width": width, **delta,
                                        "baseline_png_sha256": sha256(shots[0]).hexdigest(),
                                        "candidate_png_sha256": sha256(shots[1]).hexdigest()})
                    finally:
                        page.close()
        finally:
            instance.close()
    return {"status": "rendered", "comparisons": records}
