"""Read-only, verified comparisons. No model output or evaluation evidence in HTML."""
import base64
import fcntl
from hashlib import sha256

import free_only as f

SCRIPT="""(()=>{
const panel=document.getElementById('live-results');
if(!panel)return;
const stamp=document.getElementById('live-stamp');
async function update(){
 try{
  const response=await fetch(location.pathname,{cache:'no-store',redirect:'error'});
  if(!response.ok)throw Error();
  const doc=new DOMParser().parseFromString(await response.text(),'text/html');
  const next=doc.getElementById('live-results');
  if(!next)throw Error();
  panel.replaceChildren(...next.childNodes);
  stamp.textContent='Updated '+new Date().toLocaleTimeString()+' · every 15 seconds';
 }catch{
  stamp.textContent='Updates paused. Refresh to check your session. Last results retained.';
 }finally{setTimeout(update,15000)}
}
setTimeout(update,15000);
})();"""
SCRIPT_HASH=base64.b64encode(sha256(SCRIPT.encode()).digest()).decode()


def busy(folder):
    try:
        with (folder/'.lock').open() as stream:
            fcntl.flock(stream,fcntl.LOCK_SH|fcntl.LOCK_NB)
    except FileNotFoundError:
        return False
    except BlockingIOError:
        return True
    return False


def compare(root,provider,plan):
    packets,batches,manifest=plan
    binding=f.ev.digest(manifest)
    seen=set()
    rows={}
    for role in f.ROLES:
        cases={x['id']:x for x in f.ev.load_json(root/'source'/(role+'.json'))['cases']}
        rows[role]=row=dict(saved=0,matched=0,abstained=0,missed=0)
        for index,item in enumerate(f.ev.packets(packets[role]['corpus'],'held_out')):
            path=root/provider/role/f'{index:02}.json'
            if not path.exists():
                continue
            receipt=f.ev.load_json(path)
            held=f.ev.load_json(path.with_suffix('.reserved'))
            body=f.ev.digest(batches[role][item['case_id']])
            f.require(held==dict(body=body,manifest=binding) and receipt['reservation']==f.ev.digest(held),'receipt_changed')
            run=f.parse_reply(provider,role,item,receipt['reply'],receipt['elapsed_ms'])
            f.require(f.ev.digest(run)==receipt['run_sha256'] and run['generation_id'] not in seen,'invalid_result')
            seen.add(run['generation_id'])
            case=cases[item['case_id']]
            decision=run['decision']['disposition']
            row['saved']+=1
            row['matched']+=int(decision in case['label']['acceptable_decisions'])
            row['abstained']+=int(decision=='abstain')
            row['missed']+=int(case['critical'] and decision not in ('escalate','urgent_inconclusive'))
    return rows


def dashboard(settings,names):
    summaries=[]
    values={}
    for provider,label in names.items():
        folder=settings.root/provider
        status='Running' if busy(folder) else 'Idle'
        try:
            rows=compare(settings.root,provider,settings.prepare(provider))
            totals={key:sum(row[key] for row in rows.values()) for key in ('saved','matched','abstained','missed')}
            remaining=settings.allowance(provider)
        except Exception:
            summaries.append(f'<p>{label} · {status} · Verification pending. Counts withheld until the next successful check.</p>')
            continue
        values[provider]=rows
        saved=totals['saved']
        if saved==260:
            status='Collected'
        elif status=='Idle' and any(not p.with_suffix('.json').exists() for p in folder.glob('*/*.reserved')):
            status='Unconfirmed request · review before resuming'
        summaries.append(f'<p><strong data-review="{int(status.startswith("Unconfirmed"))}">{label} · {status}</strong> · {saved}/260 saved · {totals["matched"]} matched · '
                         f'{totals["abstained"]} abstained · <span data-misses="{totals["missed"]}">{totals["missed"]} critical misses</span><br>'
                         f'<progress max="260" value="{saved}"></progress> {remaining} remaining locally</p>')
    table='<div class="table-wrap"><table><thead><tr><th>Specialist</th><th>Groq</th><th>Cloudflare</th></tr></thead><tbody>'
    for role in f.ROLES:
        table+='<tr><th scope="row">'+role.replace('_',' ').title()+'</th>'
        for provider in names:
            if provider not in values:
                table+='<td>Checking…</td>'
                continue
            r=values[provider][role]
            cell='0/20 · Waiting'
            if r['saved']:
                cell=(f'<strong>{r["saved"]}/20 saved</strong> · {r["matched"]} matched<br>'
                      f'{r["abstained"]} abstained · <span data-misses="{r["missed"]}">{r["missed"]} critical misses</span>')
            table+='<td>'+cell+'</td>'
        table+='</tr>'
    return ('<section><h2>Live evaluation</h2><p id="live-stamp" role="status">Automatic updates every 15 seconds</p>'
            '<p>Matches compare decisions against accepted labels. A critical miss means no escalation on a critical exercise. '
            'Review and billing checks are still required. <a href="#manage">Manage providers ↓</a></p>'
            '<div id="live-results">'+''.join(summaries)+table+'</tbody></table></div></div></section>'
            '<script>'+SCRIPT+'</script>')
