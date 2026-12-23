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
  const listen=find('#guardian-listen'), noteSpeech=find('#guardian-speech');
  const transcript=find('#guardian-transcript');
  const synth=window.speechSynthesis;
  let speaking=false, previous=new Map(), lastStage='';
  const cast=['Daniel','Tessa','Reed','Samantha','Rishi','Moira','Eddy','Karen','Fred','Flo','Rocko','Sandy','Ralph','Shelley'];
  function localVoices() {
    const local=synth?.getVoices().filter(v=>v.localService && /^en([-_]|$)/i.test(v.lang)) || [];
    const preferred=cast.map(name=>local.find(v=>v.name===name || v.name?.startsWith(name+' ('))).filter(Boolean);
    return preferred.length ? preferred : local;
  }
  // Chromium populates its voice list asynchronously after the first request.
  localVoices();
  synth?.addEventListener?.('voiceschanged',()=>{
    if (!speaking && localVoices().length) noteSpeech.textContent='Local voices ready. Enable live updates for new handoffs.';
  });
  function mute(message) {
    if (speaking) synth.cancel();
    speaking=false;
    listen.textContent='Listen to handoffs';
    listen.setAttribute('aria-pressed','false');
    noteSpeech.textContent=message;
  }
  function say(index,text) {
    if (!speaking || document.hidden) return;
    const voices=localVoices();
    if (!voices.length) return mute('No local English voice. Read the transcript below.');
    const line=new SpeechSynthesisUtterance(text);
    line.voice=voices[index%voices.length];
    line.lang=line.voice.lang;
    line.onerror=e=>{
      if (speaking && !['interrupted','canceled'].includes(e.error)) mute('Speech unavailable. Read the transcript below.');
    };
    synth.speak(line);
  }
  const speakers=new WeakMap();
  function log(index,text) {
    const row=document.createElement('li');
    row.textContent=text;
    speakers.set(row,index);
    transcript.append(row);
    if (transcript.children.length>60) transcript.firstElementChild.remove();
    say(index,text);
  }
  const stages={
    queued:'The investigation is queued.',planning:'I am planning the investigation.',
    delegating:'I am coordinating specialist reviews.',reporting:'I am preparing the report.',
    completed:'The investigation is complete. Please review the saved results.',
    bounded:'The investigation reached its limit.',stopped:'The investigation stopped.',
    'needs review':'Analyst review is needed.'
  };
  function announce(stage,states) {
    if (!stage) return;
    const active=['planning','delegating','reporting'].includes(stage);
    if (!active && speaking && lastStage && stage!==lastStage) synth.cancel();
    if (stage!==lastStage && active) log(0,'Gabriel. '+stages[stage]);
    actors.forEach((actor,i)=>{
      const role=actor.dataset.role, status=states.get(role);
      if (!role || !status || status===previous.get(role) || status.startsWith('Not assigned')) return;
      const [name,area]=actor.getAttribute('aria-label').split(' · ');
      if (status==='running' && active) {
        log(0,'Gabriel. '+name+', please review '+area+'.');
        log(i+1,name+'. I am reviewing '+area+'.');
      } else if (status.startsWith('Selected')) log(0,'Gabriel. '+name+' is assigned to '+area+'.');
      else if (status==='completed requires review') log(i+1,name+'. My review is complete. Gabriel, the result needs analyst review.');
      else log(i+1,name+'. '+area+'. Recorded status, '+status+'.');
    });
    if (stage!==lastStage && !active) log(0,'Gabriel. '+(stages[stage] || 'Recorded status, '+stage+'.'));
    previous=states;
    lastStage=stage;
  }
  listen.onclick=()=>{
    if (speaking) return mute('Muted. The transcript remains available.');
    if (!localVoices().length || !window.SpeechSynthesisUtterance)
      return mute('No local English voice available. Read the transcript or try again.');
    speaking=true;
    listen.textContent='Mute handoffs';
    listen.setAttribute('aria-pressed','true');
    noteSpeech.textContent='Local speech on. Enable live updates to follow this run.';
    say(0,'Gabriel. '+(lastStage ? 'Last saved stage, '+lastStage+'.' : 'No investigation selected.'));
    const latest=transcript.lastElementChild;
    if (latest && speakers.get(latest)) say(speakers.get(latest),latest.textContent);
  };
  document.addEventListener('visibilitychange',()=>{if (document.hidden && speaking) mute('Muted while hidden.');});
  window.addEventListener('pagehide',()=>mute('Muted.'));
  const live=document.getElementById('live-updates');
  if (live) new MutationObserver(()=>{
    if (speaking && live.getAttribute('aria-pressed')!=='true') mute('Live updates paused. Speech muted.');
  }).observe(live,{attributes:true,attributeFilter:['aria-pressed']});
  function render() {
    const stage = card?.querySelector('[data-run-state]')?.textContent || '';
    const active = ['planning','delegating','reporting'].includes(stage);
    if (stage) find('#guardian-stage').textContent = 'Supervisor · ' + stage;
    const states = new Map(Array.from(card?.querySelectorAll('[data-specialist]') || [],
      node => [node.dataset.specialist,node.textContent]));
    announce(stage,states);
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
