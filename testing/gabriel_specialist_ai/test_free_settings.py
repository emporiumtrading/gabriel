from types import SimpleNamespace
from threading import Event
import time

import pytest
import free_settings as ui
from gabriel.identity import model_transport as transport


@pytest.fixture
def panel(tmp_path,monkeypatch):
    monkeypatch.setenv('GABRIEL_AI_EGRESS_PROXY',transport.AI_EGRESS_PROXY)
    owner=SimpleNamespace(role='owner')
    wb=SimpleNamespace(_token='session',service=SimpleNamespace(whoami=lambda _:owner),
        _form=lambda path,label,html:html+label,_page=lambda title,html,principal:html)
    settings=ui.Settings(tmp_path)
    for provider in ui.NAMES:
        (tmp_path/provider).mkdir()
    monkeypatch.setattr(settings,'prepare',lambda p:())
    yield settings,wb,owner
    settings.forget('session')


@pytest.mark.parametrize('provider',ui.NAMES)
def test_session_and_controls(panel,provider,monkeypatch):
    settings,wb,owner=panel
    def post(action,**fields):
        return settings.route(wb,owner,'POST',dict(csrf='checked',action=action,**fields))
    def page():
        return settings.route(wb,owner,'GET',{})[1]
    with pytest.raises(ui.AccessDenied):
        settings.route(wb,SimpleNamespace(role='analyst'),'GET',{})
    assert 'type="password"' not in page()
    post('enable')
    assert page().count('/20</li>')==26
    key='gsk_'+'x'*30 if provider=='groq' else 'y'*32
    model=ui.f.routes.upstream_model(ui.f.MODEL,provider)
    def request(host,secret,method,path,*args):
        assert method=='GET' and secret==key and host==ui.f.routes.FREE_HOSTS[provider]
        if provider=='groq':
            assert path=='/openai/v1/models'
            return dict(data=[dict(id=model)])
        assert path.startswith('/client/v4/accounts/'+'a'*32+'/ai/models/search')
        return dict(success=True,result=[dict(name=model)])
    monkeypatch.setattr(transport,'_request',request)
    fields=dict(provider=provider,api_key=key,free='yes')
    if provider=='cloudflare':
        fields['account']='a'*32
    post('connect',**fields)
    assert key not in page() and 'Connected for this session' in page()
    wb._token='other'
    assert 'Connected for this session' not in page()
    wb._token='session'
    with pytest.raises(ui.AccessDenied):
        post('start',provider=provider,model='paid',approve='yes')
    running=Event()
    def execute(folder,client,*,pause,before_send,progress):
        before_send()
        running.set()
        assert pause(3)
        before_send()
        pytest.fail('should not dispatch after pause')
    monkeypatch.setattr(ui.f,'execute',execute)
    post('start',provider=provider,model=model,approve='yes')
    assert running.wait(2)
    post('pause',provider=provider)
    for _ in range(100):
        if not settings.active:break
        time.sleep(.01)
    assert 'Paused.' in page()
    post('revoke',provider=provider)
    assert 'Connected for this session' not in page()
    post('disable')
    assert not settings.sessions


def test_expiration_and_quota(panel,monkeypatch):
    settings,wb,owner=panel
    settings.action(wb,dict(action='enable',csrf='checked'))
    state=settings.sessions[ui.session(wb._token)]
    state['stops']['groq']=Event()
    state['timer'].function(*state['timer'].args)
    assert state['stops']['groq'].is_set() and not settings.sessions
    for role in ui.f.ROLES[:5]:
        folder=settings.root/'groq'/role
        folder.mkdir()
        for index in range(20):
            ui.f.save(folder/f'{index:02}.json',dict(time=time.time(),reply=dict(usage=dict(prompt_tokens=500,completion_tokens=200))))
    counts,left=ui.summary(settings.root/'groq','groq')
    assert sum(counts.values())==100 and '0 requests' in left and 'suspended' in left


def test_manage_other_provider_during_run(panel,monkeypatch):
    settings,wb,owner=panel
    settings.action(wb,dict(action='enable',csrf='checked'))
    state=settings.sessions[ui.session(wb._token)]
    settings.active['groq']=state
    state['stops']['groq']=Event()
    original=object()
    state['clients']['groq']=original
    monkeypatch.setattr(transport.FreeOnlyTransport,'check_model',lambda self:None)
    def connect(provider):
        fields=dict(action='connect',csrf='checked',provider=provider,api_key='y'*32,free='yes')
        if provider=='cloudflare':
            fields['account']='a'*32
        settings.action(wb,fields)
    html=settings.route(wb,owner,'GET',{})[1]
    assert 'Test and connect Cloudflare' in html and 'Disconnect Groq' not in html
    with pytest.raises(ui.AccessDenied):
        connect('groq')
    connect('cloudflare')
    assert 'cloudflare' in state['clients']
    settings.action(wb,dict(action='revoke',csrf='checked',provider='cloudflare'))
    assert state['clients']=={'groq':original} and not state['stops']['groq'].is_set()


def test_external_run_and_live_results(panel,monkeypatch):
    import free_dashboard as dashboard
    settings,wb,owner=panel
    settings.action(wb,dict(action='enable',csrf='checked'))
    def compare(root,provider,plan):
        return {role:dict(saved=3,matched=1,abstained=2,missed=1) for role in ui.f.ROLES}
    monkeypatch.setattr(dashboard,'compare',compare)
    with (settings.root/'groq'/'.lock').open('a') as stream:
        ui.fcntl.flock(stream,ui.fcntl.LOCK_EX)
        html=settings.route(wb,owner,'GET',{})[1]
        assert html.count('<th scope="row">')==13
        assert 'Groq · Running' in html and '39/260 saved' in html and '13 critical misses' in html
        assert 'Test and connect Cloudflare' in html and 'Test and connect Groq' not in html
        assert 'setTimeout(update,15000)' in html and 'panel.replaceChildren' in html
    assert not dashboard.busy(settings.root/'groq')


def test_concurrent_batches_have_independent_stops(panel,monkeypatch):
    settings,wb,owner=panel
    settings.action(wb,dict(action='enable',csrf='checked'))
    state=settings.sessions[ui.session(wb._token)]
    started={p:Event() for p in ui.NAMES}
    state['clients'].update({p:SimpleNamespace(provider=p) for p in ui.NAMES})
    def execute(folder,client,*,pause,before_send,progress):
        before_send()
        started[client.provider].set()
        pause(5)
        before_send()
        return True
    monkeypatch.setattr(ui.f,'execute',execute)
    for p in ui.NAMES:
        start=dict(action='start',csrf='checked',provider=p,approve='yes',model=ui.f.routes.upstream_model(ui.f.MODEL,p))
        settings.action(wb,start)
        assert started[p].wait(2)
        with pytest.raises(ui.AccessDenied):
            settings.action(wb,start)
    html=settings.route(wb,owner,'GET',{})[1]
    assert 'Pause Groq' in html and 'Pause Cloudflare' in html
    for p in ['cloudflare','groq']:
        assert not state['stops'][p].is_set()
        settings.action(wb,dict(action='pause',csrf='checked',provider=p))
        for _ in range(100):
            if p not in settings.active: break
            time.sleep(.01)
        assert p not in settings.active
        assert 'Paused.' in state['messages'][p]
    assert not settings.active


def test_cloudflare_can_start_while_original_groq_process_holds_lock(panel,monkeypatch):
    settings,wb,owner=panel
    settings.action(wb,dict(action='enable',csrf='checked'))
    state=settings.sessions[ui.session(wb._token)]
    state['clients']['cloudflare']=object()
    started=Event()
    def execute(folder,client,*,pause,before_send,progress):
        before_send()
        started.set()
        pause(5)
        before_send()
        return True
    monkeypatch.setattr(ui.f,'execute',execute)
    with (settings.root/'groq'/'.lock').open('a') as stream:
        ui.fcntl.flock(stream,ui.fcntl.LOCK_EX)
        html=settings.route(wb,owner,'GET',{})[1]
        assert 'Start or resume Cloudflare' in html and 'Start or resume Groq' not in html
        settings.action(wb,dict(action='start',csrf='checked',provider='cloudflare',approve='yes',
                                model=ui.f.routes.upstream_model(ui.f.MODEL,'cloudflare')))
        assert started.wait(2)
        assert all(ui.busy(settings.root/p) for p in ui.NAMES)
        settings.action(wb,dict(action='pause',csrf='checked',provider='cloudflare'))
        for _ in range(100):
            if not settings.active:break
            time.sleep(.01)
        assert ui.busy(settings.root/'groq') and not ui.busy(settings.root/'cloudflare')
