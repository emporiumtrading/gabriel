"""Offline free-route conformance. All replies and attestations are fixtures."""
from copy import deepcopy
import json
import pytest

from gabriel.identity import model_transport as transport
from gabriel.identity.model_protocol import ProbeError
import free_only as f
from test_qualification import source
from test_approved_trial import Client
from qualification import plan


class Fake:
    def __init__(self,provider):
        self.provider=provider
        self.inner=Client()
        self.sent=0
        self.reject=None

    def send(self,body):
        self.sent+=1
        if self.reject:
            raise ProbeError(self.reject)
        reply=self.inner.request('POST','/api/v1/chat/completions',body)
        reply.pop('provider')
        reply['model']=body['model']
        reply['usage'].pop('cost')
        reply['id']='fixture-'+str(self.sent)
        return reply


@pytest.fixture(scope='module')
def sealed(tmp_path_factory):
    root=tmp_path_factory.mktemp('sealed')
    for role in f.ROLES:
        f.save(root/(role+'.json'),source(role))
    _,batch,manifest=plan(root)
    seal=dict(manifest_sha256=f.ev.digest(manifest),analyst_id='fixture',reviewed_at='2025-01-01T00:00:00Z',
              rights_checked=True,independent_selection=True,labels_reviewed=True,provider_sharing_approved=True)
    f.save(root/'seal.json',seal)
    f.save(root/'manifest.json',manifest)
    return root,f.ev.digest(seal),batch


@pytest.mark.parametrize('provider',['groq','cloudflare'])
def test_every_role_isolated_free_run(sealed,tmp_path,provider):
    root,seal,original=sealed
    packets,batches,m=f.prepare(root,provider,seal)
    assert len(m['roles'])==13 and m['maximum_usd']=='0' and not m['paid_fallback']
    for role,batch in batches.items():
        assert len(batch)==20
        for cid,body in batch.items():
            assert body['messages']==original[role][cid]['messages']
            assert 'provider' not in body and 'tools' not in body
            assert body['model']==f.routes.upstream_model(f.MODEL,provider)
    binding=dict(mode=f.MODE, provider=provider, source_seal=seal,
                 manifest_sha256=f.ev.digest(m),minimized_evidence_approved=True,
                 dedicated_free_account_required=True,paid_fallback=False)
    f.save(tmp_path/'authorization.json',binding)
    f.save(tmp_path/'manifest.json',m)
    f.authorize(tmp_path,m,f.ev.digest(binding))
    with pytest.raises(ValueError):
        f.authorize(tmp_path,m,seal)
    with pytest.raises(ValueError):
        f.authorize(tmp_path,dict(m,provider='openrouter'),f.ev.digest(binding))
    client=Fake(provider)
    now=[100000]
    def pause(delay):now[0]+=delay
    def run():
        return f.execute(tmp_path,client,packets,batches,m,clock=lambda:now[0],pause=pause,progress=lambda _:None)
    while not run():
        assert 0<client.sent<260
        before=client.sent
        assert not run() and before==client.sent
        now[0]+=86401
    assert client.sent==260
    assert run() and client.sent==260
    for role in f.ROLES:
        assert len(f.ev.load_json(tmp_path/role/'worksheet.json'))==20
        f.save(tmp_path/role/'reviews.json',[])
    f.save(tmp_path/'billing.json',{'fixture-'+str(i):0 for i in range(1,261)})
    assert not f.execute(tmp_path,None,deepcopy(packets),batches,m,score=True)
    assert not f.ev.load_json(tmp_path/'report.json')['production_admission']
    (tmp_path/'billing.json').write_text('{}')
    with pytest.raises(ValueError,match='billing_not_reconciled'):
        f.execute(tmp_path,None,deepcopy(packets),batches,m,score=True)
    first=tmp_path/f.ROLES[0]/'00.json'
    first.write_text(first.read_text().replace('abstain','benign'))
    with pytest.raises(ValueError,match='run_changed'):
        run()


def test_free_limits():
    assert f.capacity('groq',[dict(time=1,units=1200)],2)==60
    assert f.capacity('groq',[dict(time=1,units=1200)]*100,100)==None
    assert f.capacity('groq',[dict(time=1,units=7000)]*28,100)==None
    assert f.capacity('cloudflare',[dict(time=1,units=9800)],100)==None
    assert f.capacity('cloudflare',[dict(time=1,units=9800)],86402)==0
    with pytest.raises(ValueError):
        f.capacity('openrouter',[],10)


@pytest.mark.parametrize('error',['provider_http_429','provider_transport_unresolved'])
def test_no_fallback_or_automatic_replay(sealed,tmp_path,error):
    packets,batches,m=f.prepare(sealed[0],'groq',sealed[1])
    client=Fake('groq');client.reject=error
    with pytest.raises(ProbeError,match=error):
        f.execute(tmp_path,client,packets,batches,m)
    assert client.sent==1
    if error=='provider_transport_unresolved':
        with pytest.raises(ValueError,match='unresolved_reservation'):
            f.execute(tmp_path,client,packets,batches,m)
        assert client.sent==1
    with pytest.raises(ValueError,match='free_only_required'):
        f.execute(tmp_path,client,packets,batches,dict(m,paid_fallback=True))


@pytest.mark.parametrize('provider',['groq','cloudflare'])
def test_result_bounds_and_billing(sealed,provider):
    packets,batches,m=f.prepare(sealed[0],provider,sealed[1])
    role=f.ROLES[0]
    item=f.ev.packets(packets[role]['corpus'],'held_out')[0]
    reply=Fake(provider).send(batches[role][item['case_id']])
    for patch in [dict(cost=0.001),dict(estimated_cost='1'),dict(completion_tokens=769)]:
        changed=deepcopy(reply);changed['usage'].update(patch)
        with pytest.raises(ValueError):
            f.parse_reply(provider,role,item,changed,10)
    with pytest.raises(ValueError):
        f.parse_reply(provider,role,item,dict(reply,model='fallback'),10)


@pytest.mark.parametrize('provider',['groq','cloudflare'])
def test_transport_is_pinned(monkeypatch,provider):
    monkeypatch.setenv('GABRIEL_AI_EGRESS_PROXY',transport.AI_EGRESS_PROXY)
    calls=[]
    monkeypatch.setattr(transport,'_request',lambda *a,**kw:calls.append(a))
    class Credential:
        def reveal(self):return ('gsk_' if provider=='groq' else '')+'x'*32
    account='a'*32 if provider=='cloudflare' else ''
    with pytest.raises(ProbeError):
        transport.FreeOnlyTransport(provider,Credential(),confirmed_plan='paid',account=account)
    with pytest.raises(ProbeError):
        transport.FreeOnlyTransport(provider,Credential(),confirmed_plan=provider+':free',account='../other')
    client=transport.FreeOnlyTransport(provider,Credential(),confirmed_plan=provider+':free',account=account)
    body=dict(model=f.routes.upstream_model(f.MODEL,provider),messages=[],**f.routes.parameters(f.MODEL,provider))
    client.send(body)
    assert calls[0][0]==f.routes.FREE_HOSTS[provider]
    assert calls[0][3]==('/openai/v1/chat/completions' if provider=='groq' else
                         '/client/v4/accounts/'+account+'/ai/v1/chat/completions')
    for invalid in [dict(body,model='paid'),dict(body,provider='openrouter'),dict(body,stream=True)]:
        with pytest.raises(ProbeError):client.send(invalid)
    monkeypatch.delenv('GABRIEL_AI_EGRESS_PROXY')
    with pytest.raises(ProbeError):client.send(body)
    assert len(calls)==1


def test_case_reservations_reduce_free_budget_without_scoring(tmp_path):
    folder=tmp_path/'.case-usage'
    folder.mkdir()
    (folder/'1.json').write_text(json.dumps(dict(time=50,units=8000,status="reserved")))
    assert f.capacity("groq",f.case_usage(tmp_path),60)==51
    assert f.capacity("groq",f.case_usage(tmp_path),86451)==0


def test_case_provider_minimized_and_single_attempt(tmp_path,monkeypatch):
    from types import SimpleNamespace
    from hunt_provider import submit
    provider="groq"
    folder=tmp_path/provider
    folder.mkdir()
    sent=[]
    class Saved:
        def revisions(self, token):return {provider:1}
        def restore(self, token, p, revision):return ("opaque","")
    class Transport:
        def __init__(self, p, key, confirmed_plan, account):
            assert p==provider and confirmed_plan=="groq:free"
        def send(self,body):
            sent.append(body)
            return dict(model=body["model"],usage=dict(prompt_tokens=200,completion_tokens=80),
                        choices=[dict(finish_reason="stop",message=dict(content=json.dumps(dict(
                            reference="E1",hypothesis="May indicate maintenance",alternative="Could reflect misuse",question="Which records agree?"
                        ))))])
    monkeypatch.setattr(f,"FreeOnlyTransport",Transport)
    args=(SimpleNamespace(root=tmp_path),Saved(),"local",provider,"identity_access")
    with pytest.raises(ValueError):
        submit(*args,["private-host"])
    assert not sent
    facts=["remote login group observed"]
    result=submit(*args,facts)
    assert result["status"]=="review"
    assert f.case_usage(folder)[0]["units"]==280
    with pytest.raises(ValueError,match="quota or pacing"):
        submit(*args,facts)
    assert len(sent)==1


def test_hunt_panel_replays_and_stops_before_next_provider(monkeypatch):
    import hunt_provider as hp
    from gabriel.identity.hunt_reasoning import FOCUS
    from testing.gabriel_identity.test_hunt_session import Hunt, fixture
    h=Hunt(["lineage"])
    h.accept(fixture(h.plan()))
    saved=[]
    def send(settings,store,token,provider,role,facts,prior):
        assert all("unit-01" not in x for x in facts)
        return dict(role=role,opinion=dict(reference="E1"))
    monkeypatch.setattr(hp,"submit",send)
    assignments=dict.fromkeys(FOCUS,"cloudflare")
    args=(None,None,None,h.receipts,assignments)
    with pytest.raises(ValueError):
        hp.review_case(*args,check=lambda:None,record=saved.append)
    def stop():
        if len(saved)==2:raise InterruptedError
    with pytest.raises(InterruptedError):
        hp.review_case(*args,approved=True,check=stop,record=saved.append)
    assert len(saved)==2 and saved[1]["prior"]==("telemetry_health","E1")
    saved.clear()
    hp.review_case(*args,approved=True,check=lambda:None,record=saved.append)
    assert len(saved)==13
