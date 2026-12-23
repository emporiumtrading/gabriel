(() => {
  const room = document.getElementById('guardian-room');
  if (!room) return;
  const find = selector => room.querySelector(selector);
  const actors = Array.from(room.querySelectorAll('[data-role]'));
  const select = find('#guardian-role');
  const draft = find('textarea');
  const card = document.getElementById('run-' + room.dataset.runId);
  const current = find('#guardian-current');
  const original = current.textContent;
  const rays = find('.guardian-rays');
  let selected = '';
  for (const actor of actors) {
    const line = document.createElementNS('http://www.w3.org/2000/svg', 'line');
    for (const axis of ['x','y']) {
      line.setAttribute(axis + '1', '50');
      line.setAttribute(axis + '2', parseFloat(getComputedStyle(actor).getPropertyValue('--' + axis)));
    }
    rays.append(line);
    actor.addEventListener('click', () => {
      selected = actor.dataset.role;
      if (select) select.value = selected;
      render();
    });
  }
  function render() {
    const stage = card?.querySelector('[data-run-state]')?.textContent || '';
    const active = ['planning','delegating','reporting'].includes(stage);
    if (stage) find('#guardian-stage').textContent = 'Supervisor · ' + stage;
    const states = new Map(Array.from(card?.querySelectorAll('[data-specialist]') || [],
      node => [node.dataset.specialist,node.textContent]));
    const working = [];
    actors.forEach((actor, index) => {
      const role = actor.dataset.role;
      const status = states.get(role) || actor.dataset.state;
      const running = active && (role ? status === 'running' : stage !== 'delegating');
      actor.classList.toggle('working', running);
      actor.classList.toggle('delegated', !!role && states.has(role) && !status.startsWith('Not assigned'));
      rays.children[index].classList.toggle('working', running);
      actor.setAttribute('aria-pressed',String(selected === role));
      if (role) {
        const label = actor.getAttribute('aria-label').split(' · ').slice(0,2).join(' · ');
        actor.setAttribute('aria-label', label + ' · ' + status);
        if (running) working.push(label);
        if (selected === role) current.textContent = label + ' · ' + status + (!active && status === 'running' ? ' (last saved state)' : '');
      }
    });
    if (!selected) current.textContent = working.length ? 'Working · ' + working.join(', ') : original;
    for (const a of room.querySelectorAll('[data-answer]')) a.hidden = !!selected && selected !== a.dataset.answer;
    const saved = card?.querySelector('[data-saved-report]');
    if (saved) {
      const report = find('#guardian-report');
      report.hidden = !saved.hasAttribute('href') || saved.closest('p').hidden;
      if (report.hidden) report.removeAttribute('href');
      else report.href = saved.href;
    }
  }
  if (card) new MutationObserver(render).observe(card,{subtree:true,childList:true,attributes:true});
  render();
  if (!select) return;
  select.addEventListener('change', () => { selected = select.value; render(); });
  const suggest = find('#guardian-suggest');
  suggest.hidden = false;
  suggest.onclick = () => {
    if (!draft.value.trim()) draft.value = actors.find(a => a.dataset.role === selected).dataset.prompt;
    draft.focus();
  };
  const SR = window.SpeechRecognition || window.webkitSpeechRecognition;
  if (!SR?.available || !('processLocally' in SR.prototype)) return;
  const mic = find('#guardian-mic'), note = find('#guardian-note');
  let voice;
  mic.hidden = false;
  mic.onclick = async () => {
    if (voice) { voice.stop(); return; }
    const unavailable = 'Local dictation unavailable. Type your question instead.';
    mic.disabled = true;
    try {
      if (await SR.available({langs:['en-US'],processLocally:true}) !== 'available' || document.hidden) {
        note.textContent = unavailable; return;
      }
      const engine = new SR();
      engine.lang = 'en-US';
      engine.processLocally = true;
      if (engine.processLocally !== true) return;
      engine.onresult = event => {
        draft.value = (draft.value + ' ' + event.results[0][0].transcript).trim().slice(0,900);
        note.textContent = 'Review your transcript before continuing.';
      };
      engine.onerror = () => { note.textContent = unavailable; };
      engine.onend = () => { voice = null; mic.textContent = 'Dictate'; };
      engine.start();
      voice = engine;
      mic.textContent = 'Stop dictation';
    } catch { note.textContent = unavailable; }
    finally { mic.disabled = false; }
  };
  document.addEventListener('visibilitychange', () => { if (document.hidden) voice?.abort(); });
})();
