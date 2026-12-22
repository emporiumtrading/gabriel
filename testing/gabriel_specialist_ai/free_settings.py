"""Owner-only Workbench controls for the sealed local E2 package."""
import fcntl
from hashlib import sha256
from html import escape
from pathlib import Path
from threading import Event, RLock, Thread, Timer
import time

from gabriel.identity.service import AccessDenied
from gabriel.identity.vault import ProviderCredential
from gabriel.identity.model_protocol import ProbeError
import free_only as f
from free_dashboard import busy, dashboard

PATH='/personal-providers/free'
NAMES={'groq':'Groq','cloudflare':'Cloudflare Workers AI'}


def session(token):
    return sha256(token.encode()).digest()


def summary(folder,provider):
    history=[]
    counts={}
    now=time.time()
    for role in f.ROLES:
        receipts=list((folder/role).glob('[0-9][0-9].json'))
        counts[role]=len(receipts)
        for path in receipts:
            record=f.ev.load_json(path)
            if now-record['time']<86400:
                usage=record['reply']['usage']
                history.append(dict(time=record['time'],units=f.units(provider,usage['prompt_tokens'],usage['completion_tokens'])))
    used=sum(item['units'] for item in history)
    limits=f.LIMITS[provider]
    if provider=='groq':
        left=f"{limits['day_requests']-len(history)} requests · {limits['day_tokens']-used:,} tokens"
    else:
        left=f"{limits['day_neurons']-used:,} estimated neurons"
    if f.capacity(provider,history,now) is None:
        left+=' · suspended until capacity returns'
    return counts,left


class Settings:
    def __init__(self,root=Path('/free')):
        self.root=root
        self.lock=RLock()
        self.sessions={}
        self.active=None

    def allowance(self,provider):
        return summary(self.root/provider,provider)[1]

    def forget(self,token,expected=None):
        with self.lock:
            key=session(token)
            current=self.sessions.get(key)
            if current and (expected is None or current is expected):
                current['timer'].cancel()
                current['stop'].set()
                current['clients'].clear()
                del self.sessions[key]

    def prepare(self,provider):
        folder=self.root/provider
        packets,batches,manifest=f.prepare(self.root/'source',provider,(self.root/'source.seal').read_text().strip())
        f.authorize(folder,manifest,(folder/'approval.sha256').read_text().strip())
        return packets,batches,manifest

    def run(self,state,provider,service,token):
        stop=state['stop']
        def check():
            if stop.is_set() or service.whoami(token).role!='owner' or stop.is_set():
                raise InterruptedError
        try:
            folder=self.root/provider
            with (folder/'.lock').open('a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                args=self.prepare(provider)
                check()
                complete=f.execute(folder,state['clients'][provider],*args,pause=stop.wait,
                    before_send=check,progress=lambda msg:state.update(status=msg))
                message='Collection complete. Review and billing reconciliation pending.' if complete else 'Daily allowance reached. Resume after reset.'
        except InterruptedError:
            message='Paused. Check your session before resuming.'
        except BlockingIOError:
            message='Another process holds this evaluation. Wait for it to finish.'
        except Exception as error:
            message=failure(error)
        finally:
            with self.lock:
                state['status']=message
                self.active=None

    def action(self,wb,fields):
        token=wb._token
        key=session(token)
        action=fields.get('action')
        provider=fields.get('provider')
        required={'csrf','action'}
        if action in ('connect','revoke','start'):
            if provider not in NAMES:
                raise AccessDenied('invalid_provider')
            required.add('provider')
        if action=='connect':
            required.update(['api_key','free'])
            if provider=='cloudflare':
                required.add('account')
        if action=='start':
            required.update(['model','approve'])
        if set(fields)!=required:
            raise AccessDenied('invalid_form')
        with self.lock:
            state=self.sessions.get(key)
            if action=='enable' and not state:
                state=dict(clients={},pending={},status='Ready to connect.',stop=Event())
                timer=Timer(4*3600,self.forget,args=(token,state))
                timer.daemon=True
                state['timer']=timer
                self.sessions[key]=state
                timer.start()
                return
            if not state:
                raise AccessDenied('free_mode_required')
            if action=='disable':
                self.forget(token)
                return
            if action=='pause' and self.active is state:
                state['stop'].set()
                return
            if action=='revoke':
                state['pending'].pop(provider,None)
                if self.active is state and state['running']==provider:
                    raise AccessDenied('pause_before_disconnect')
                state['clients'].pop(provider,None)
                state['status']='Disconnected locally. Rotate the key at the provider to revoke it there.'
                return
            if action=='connect' and (busy(self.root/provider) or
                    self.active and self.active['running']==provider):
                raise AccessDenied('active_provider')
            if action=='start' and (self.active is not None or any(busy(self.root/p) for p in NAMES)):
                raise AccessDenied('evaluation_running')
            if action=='start' and fields['approve']=='yes' and provider in state['clients'] and fields['model']==f.routes.upstream_model(f.MODEL,provider):
                self.active=state
                state.update(stop=Event(),running=provider,status='Checking sealed requests…')
                Thread(target=self.run,args=(state,provider,wb.service,token),daemon=True).start()
                return
            if action!='connect' or fields['free']!='yes':
                raise AccessDenied('free_plan_required')
            state['clients'].pop(provider,None)
            marker=object()
            state['pending'][provider]=marker
        try:
            self.prepare(provider)
            client=f.FreeOnlyTransport(provider,ProviderCredential(fields['api_key']),
                confirmed_plan=provider+':free',account=fields.get('account',''))
            client.check_model()
            if wb.service.whoami(token).role!='owner':
                raise AccessDenied('owner_required')
            status=NAMES[provider]+' model access checked. No inference sent.'
        except Exception as error:
            status=failure(error)
            client=None
        with self.lock:
            if self.sessions.get(key) is state and state['pending'].get(provider) is marker:
                if client:
                    state['clients'][provider]=client
                state['status']=status

    def route(self,wb,principal,method,fields):
        if principal.role!='owner':
            raise AccessDenied('owner_required')
        if method=='POST':
            self.action(wb,fields)
            return '303 See Other',b'',[('Location',PATH)]
        with self.lock:
            state=self.sessions.get(session(wb._token))
            content=self.render(wb,state)
        content=dashboard(self,NAMES)+content
        return '200 OK',wb._page('Free AI Only',content,principal),[]

    def render(self,wb,state):
        def form(action,label,provider='',extra=''):
            hidden=f'<input type="hidden" name="action" value="{action}">'
            if provider:
                hidden+=f'<input type="hidden" name="provider" value="{provider}">'
            return wb._form(PATH,label,hidden+extra)
        body=('<h2 id="manage">Manage providers</h2><p><a href="/personal-providers">← My AI key</a> / Specialist evaluation</p>'
              '<h2>13 specialists · 260 requests per provider</h2>'
              '<p>Only the approved E2 exercises can run here. No paid fallback. Case AI settings are separate.</p>'
              '<p>Use dedicated Free accounts. Gabriel cannot verify your billing plan. A paid key could incur charges. '
              'Keys stay in memory for up to four hours, until sign-out or until you disconnect.</p>')
        if not state:
            body+=form('enable','Enable Free AI Only')
        elif self.active is not state:
            body+=form('disable','Turn off Free AI Only and clear keys')
        if state:
            body+='<p role="status">'+escape(state['status'])+'</p>'
            if self.active is state:
                body+=form('pause','Pause after current request')
            body+='<p><a href="'+PATH+'">Refresh progress</a></p>'
        body+='<p>Remaining amounts are local rolling 24-hour estimates. Other account usage is unknown.</p>'
        locked={p for p in NAMES if busy(self.root/p)}
        for p,label in NAMES.items():
            try:
                counts,left=summary(self.root/p,p)
            except (OSError,ValueError,KeyError,TypeError):
                body+=f'<p>{label} · Receipt check pending</p>'
                continue
            count=sum(counts.values())
            model=f.routes.upstream_model(f.MODEL,p)
            body+=f'<section><h2>{label}</h2><p>{model} · {count} of 260 saved</p><progress max="260" value="{count}"></progress><p>{left} remaining</p>'
            if state and p in state['clients']:
                body+='<p>Connected for this session</p>'
                if not self.active and not locked and count<260:
                    body+=form('start','Start or resume '+label,p,
                        f'<label>Model for all 13 specialists<select name="model"><option>{model}</option></select></label>'
                        '<label><input type="checkbox" name="approve" value="yes" required> I confirm this is still a dedicated Free account and approve sending minimized E2 evidence to '+label+'.</label>')
                if self.active is not state or state['running']!=p:
                    body+=form('revoke','Disconnect '+label,p)
            elif p in locked:
                body+='<p>Active in another window. Use the original session to pause it.</p>'
            elif state:
                account='' if p=='groq' else '<label>Account ID<input name="account" pattern="[a-f0-9]{32}" required></label>'
                prompt='Groq API key' if p=='groq' else 'Workers AI token'
                body+=form('connect','Test and connect '+label,p,account+
                    f'<label>{prompt}<input type="password" name="api_key" autocomplete="off" maxlength="512" required></label>'
                    '<label><input type="checkbox" name="free" value="yes" required> Dedicated Free account with paid usage disabled</label>')
            body+='<details><summary>Specialist progress</summary><ul>'+''.join(
                f'<li>{role.replace("_"," ").title()} · {n}/20</li>' for role,n in counts.items())+'</ul></details></section>'
        return body


def failure(error):
    return {'provider_http_401':'Credential rejected. Check the provider and key.',
            'provider_http_403':'Access denied. Check account and token permissions.',
            'provider_http_429':'Quota reached. Resume after the provider resets it.',
            'model_unavailable':'Approved model unavailable.',
            'provider_credential_invalid':'Invalid credential.',
            'credential_provider_mismatch':'Wrong credential type.',
            'unresolved_reservation_no_retry':'Unconfirmed request. Reconcile before retrying.'}.get(
                str(error) if isinstance(error,(ProbeError,f.ev.EvaluationError)) else '',
                'Stopped without fallback. Check package, connection and outstanding requests.')
