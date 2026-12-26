export function inspectPage(collect = false, tables = false) {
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
  const positions = new Map();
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
    if (tables) positions.set(node,lines.length);
    lines.push(tables ? text.replaceAll("\t"," ") : text);
  }
  if (tables) {
    // Only group already accepted text nodes. No second read of cell content.
    // One tab marks a row, two a header and three an unbound fragment.
    const groups=new Map();
    for (const [text,index] of positions) {
      const cell=text.parentElement.closest('td,th,[role=cell],[role=gridcell],[role=columnheader],[role=rowheader]');
      if (!cell) continue;
      const row=cell.closest('tr,[role=row]');
      const grid=row?.closest('table,[role=table],[role=grid]');
      const value=lines[index];
      lines[index]="\t\t\t"+value.replace(/[\r\n\u0085\u2028\u2029]/g," ");
      if (!grid || !row || grid.closest("form,[contenteditable]")) continue;
      if (!groups.has(row)) groups.set(row,[]);
      groups.get(row).push({cell,grid,index,value,text});
    }
    function singleLabel(cell,text) {
      // Permit display wrappers only when they lead to exactly one accepted node.
      for (let n=cell,depth=0;depth<6;depth++) {
        if (n.childNodes.length!==1) return false;
        n=n.firstChild;
        if (n===text) return true;
        if (!n.matches?.("span,strong,b,em,div,a,bdi,time")) return false;
      }
      return false;
    }
    let active=null,width=0,last=-1;
    for (const [row,items] of groups) {
      const first=items[0], cells=[...row.children];
      const header=cells.every(n=>n.matches('th:not([scope=row]),[role=columnheader]'));
      const data=cells.every(n=>n.matches('td,[role=cell],[role=gridcell],[role=rowheader],th[scope=row]'));
      if (cells.length<2 || cells.length>16 || items.length!==cells.length ||
          !items.every(({cell,index,value,text},i)=>cell===cells[i] && index===first.index+i &&
            !cell.matches('[rowspan],[colspan],[aria-rowspan],[aria-colspan]') &&
            !cell.querySelector('button,form,input,textarea,select,[contenteditable],table,[role=grid]') &&
            singleLabel(cell,text) && value.length<=160 &&
            !/[\x00-\x1f\u0085\u2028\u2029]/.test(value))) {
        active=null; continue;
      }
      if (header) {active=first.grid;width=cells.length;}
      else if (!data || first.grid!==active || first.index!==last+1 || cells.length!==width) {
        active=null;continue;
      }
      lines[first.index]=(header?"\t\t":"\t")+items.map(v=>v.value).join("\t");
      for (const other of items.slice(1)) lines[other.index]=null;
      last=items.at(-1).index;
    }
  }
  result.content = lines.filter(line=>line!==null).join("\n");
  if (new TextEncoder().encode(result.content).length>65536) throw new Error("Text exceeds the sharing limit. Narrow the page; nothing was shared.");
  if (!result.content) throw new Error("No supported visible text. Select another approved view.");
  return result;
}
