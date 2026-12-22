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
    post('pause')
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
    state['timer'].function(*state['timer'].args)
    assert state['stop'].is_set() and not settings.sessions
    for role in ui.f.ROLES[:5]:
        folder=settings.root/'groq'/role
        folder.mkdir()
        for index in range(20):
            ui.f.save(folder/f'{index:02}.json',dict(time=time.time(),reply=dict(usage=dict(prompt_tokens=500,completion_tokens=200))))
    counts,left=ui.summary(settings.root/'groq','groq')
    assert sum(counts.values())==100 and '0 requests' in left and 'suspended' in left
