export function inspectPage(collect = false) {
  function visibleControl(node) {
    for (let parent = node; parent; parent = parent.parentElement) {
      const style = getComputedStyle(parent);
      if (style.display === "none" || style.visibility !== "visible" || Number(style.opacity) === 0) return false;
    }
    const box = node.getBoundingClientRect();
    if (box.width <= 0 || box.height <= 0 || box.top < 0 || box.left < 0 || box.bottom > innerHeight || box.right > innerWidth) return false;
    const hit = document.elementFromPoint(box.left + box.width / 2, box.top + box.height / 2);
    return Boolean(hit && (hit === node || node.contains(hit)));
  }

  function refuseAuthenticationChallenge() {
    const challengeControls = document.querySelectorAll('input[type="password"],input[autocomplete="current-password"],input[autocomplete="one-time-code"],iframe[src*="captcha" i],iframe[title*="captcha" i],[id*="captcha" i],[class*="captcha" i]');
    if ([...challengeControls].some(visibleControl)) {
      throw new Error("Authentication or verification challenge detected. Restore access manually, then select an approved page. Gabriel will not handle credentials or verification.");
    }
    const headings = [...document.querySelectorAll("h1")].filter(visibleControl).map(node => node.textContent.trim().slice(0, 200));
    const challenge = /^(?:sign[\s-]?in|log[\s-]?in|choose (?:an )?account|authentication required|verify (?:your )?identity|confirm (?:your )?identity|enter (?:the )?(?:verification|security|one[- ]time) code|single sign[\s-]?on|multi[- ]factor authentication|two[- ]factor authentication)(?:\b|[:— -])/i;
    if (challenge.test(document.title.trim()) || headings.some(value => challenge.test(value))) {
      throw new Error("Authentication or verification challenge detected. Restore access manually, then select an approved page. Gabriel will not handle credentials or verification.");
    }
  }

    refuseAuthenticationChallenge();
  const result = {page_url: location.href, content: "", visibility: "partial",
    gaps: ["Top frame only; unloaded rows, frames, images and covered content are not verified."]};
  if (!collect) return result;
  const walker = document.createTreeWalker(document.body, NodeFilter.SHOW_TEXT);
  const lines = [];
  let visits = 0, bytes = 0, node;
  while ((node = walker.nextNode())) {
    if (++visits > 10000) throw new Error("Page is too complex. Narrow the selected view.");
    const parent = node.parentElement;
    if (!parent || parent.closest('form,input,textarea,select,button,[contenteditable],script,style,noscript,template,[hidden],[aria-hidden="true"]')) continue;
    const text = node.textContent.trim();
    if (!text) continue;
    let visible = true;
    for (let p = parent; p; p = p.parentElement) {
      const style = getComputedStyle(p);
      if (style.display === "none" || style.visibility !== "visible" || Number(style.opacity) === 0) { visible = false; break; }
    }
    if (!visible) continue;
    const range = document.createRange();
    range.selectNodeContents(node);
    const rects = [...range.getClientRects()];
    if (!rects.length || rects.some(r => r.width <= 0 || r.height <= 0 || r.top < 0 || r.left < 0 || r.bottom > innerHeight || r.right > innerWidth)) continue;
    for (let p = parent; p; p = p.parentElement) {
      const style = getComputedStyle(p), box = p.getBoundingClientRect();
      if (/(hidden|clip|scroll|auto)/.test(style.overflow + style.overflowX + style.overflowY) &&
          rects.some(r => r.top < box.top || r.left < box.left || r.bottom > box.bottom || r.right > box.right)) visible = false;
    }
    if (!visible) continue;
    // Geometry alone includes text behind dialogs and ordinary page overlays.
    for (const box of rects) {
      for (const x of [box.left + Math.min(1, box.width / 2), (box.left + box.right) / 2, box.right - Math.min(1, box.width / 2)]) {
        const y = (box.top + box.bottom) / 2;
        const hit = document.elementFromPoint(x, y);
        const caret = document.caretRangeFromPoint?.(x, y);
        if (!hit || !parent.contains(hit) || caret?.startContainer !== node) visible = false;
      }
    }
    if (!visible) continue;
    bytes += new TextEncoder().encode(text + "\n").length;
    if (bytes > 65536) throw new Error("Text exceeds the sharing limit. Narrow the page; nothing was shared.");
    lines.push(text);
  }
  result.content = lines.join("\n");
  if (!result.content) throw new Error("No supported visible text. Select another approved view.");
  return result;
}
