"""Hermetic comparison/transport checks; fabricated replies are not model evidence."""
from copy import deepcopy
import json
from pathlib import Path
from unittest.mock import ANY,patch

import pytest

from gabriel.identity.model_evaluation import digest,load_json
from gabriel.identity.model_lab import CASES,CORPUS_DIGEST,compare,preflight
from gabriel.identity.model_routes import ROUTES,RouteError,eligible,parameters
from gabriel.identity.model_transport import DeepInfraTransport,OpenRouterTransport
from gabriel.identity.model_protocol import ProbeError
from gabriel.identity.model_protocol import PROMPT,PROMPT_V2
from gabriel.identity.model_lab import invalid_identifier_fields

ROOT=Path(__file__).resolve().parents[2]


def catalog():
    return dict(data=[dict(model_id=model,provider_name=value[0],tag=value[1],status=0,
        pricing=dict(prompt='0.0000001',completion='0.0000004'),
        supported_parameters=['temperature','response_format',value[2],'reasoning']) for model,value in ROUTES.items()])


def key_data():
    return dict(is_management_key=False,is_provisioning_key=False,limit=18,limit_reset='monthly',
                usage_daily=0,usage_monthly=0,limit_remaining=18)


class Client:
    dispositions={'auth-1':'escalate','backup-1':'benign','logout-1':'abstain'}
    def __init__(self): self.posts=[]; self.invalid=False; self.unknown=False; self.route_catalog=catalog()
    def request(self,method,path,payload=None):
        if path=='/api/v1/key': return dict(data=key_data())
        if path=='/api/v1/endpoints/zdr': return self.route_catalog
        assert method=='POST' and path=='/api/v1/chat/completions'
        self.posts.append(deepcopy(payload))
        if self.unknown: raise ProbeError('provider_transport_unresolved')
        packet=json.loads(payload['messages'][1]['content'])
        obs=packet['observations'][0]['id']
        disposition=self.dispositions[obs]
        decision=dict(disposition=disposition,claims=[dict(id='claim-1',statement='Generated software fixture claim.',references=[obs])],
            alternatives=['Generated alternative.'],contradictions=['Generated contradiction review.'],uncertainty=['Generated uncertainty.'],
            reported_gaps=['source-unavailable'] if obs=='logout-1' else [],requested_actions=[])
        if self.invalid: decision['claims'][0]['references']=['invented-reference']
        return dict(id='fixture-'+str(len(self.posts)),model=payload['model'],provider=ROUTES[payload['model']][0],
            choices=[dict(finish_reason='stop',message=dict(content=json.dumps(decision)))],
            usage=dict(prompt_tokens=299,completion_tokens=227,cost=0.0002))


def corpus(): return load_json(ROOT/'testing/gabriel_model_lab/development_corpus.json')


def test_full_fixed_comparison_is_bounded_and_never_qualifies():
    client=Client(); events=[]
    report=compare(client,corpus(),events.append)
    assert len(client.posts)==report['attempted_calls']==report['validated_calls']==24
    assert report['reported_cost_usd']=='0.0048'
    assert not report['unknown_cost_possible'] and not report['quality_qualified'] and not report['production_admission']
    assert {r['run']['case_id'] for r in report['results']}==set(CASES)
    assert all(r['matched_development_label'] for r in report['results'])
    assert len([e for e in events if e['event']=='dispatch_started'])==24
    for body in client.posts:
        assert body['provider']['zdr'] and body['provider']['data_collection']=='deny'
        assert not body['provider']['allow_fallbacks'] and body['provider']['require_parameters']
        assert not any(k in body for k in ('tools','plugins','models','transforms'))
        assert 'label' not in json.loads(body['messages'][1]['content'])


def test_modified_corpus_is_rejected_before_credentials_or_dispatch():
    data=corpus(); data['cases'][0]['question']='Modified input must not reach any provider.'
    client=Client()
    with pytest.raises(ProbeError,match='pinned_generated_corpus_required'): compare(client,data)
    assert not client.posts
    assert digest(corpus())==CORPUS_DIGEST


def test_unknown_charge_stops_entire_batch_without_retry():
    client=Client(); client.unknown=True
    report=compare(client,corpus())
    assert len(client.posts)==1 and report['attempted_calls']==1
    assert report['unknown_cost_possible'] and report['validated_calls']==0


def test_invalid_decision_keeps_known_cost_and_moves_to_next_distinct_model():
    client=Client(); client.invalid=True
    report=compare(client,corpus())
    assert len(client.posts)==8 and len({p['model'] for p in client.posts})==8
    assert report['reported_cost_usd']=='0.0016' and not report['unknown_cost_possible']
    assert report['validated_calls']==0 and len(report['failures'])==8


def test_missing_catalog_routes_skip_without_paid_calls():
    client=Client(); client.route_catalog={'data':[]}
    report=compare(client,corpus())
    assert not client.posts and report['attempted_calls']==0 and len(report['failures'])==8


@pytest.mark.parametrize('change',[dict(limit=20),dict(limit_reset=None),dict(usage_daily=0.35),dict(usage_monthly=17.9),dict(limit_remaining=0.1),dict(is_management_key=True)])
def test_account_preflight_cannot_expand_budget(change):
    with pytest.raises(ProbeError): preflight({**key_data(),**change})


@pytest.mark.parametrize('model',list(ROUTES))
def test_candidate_price_and_parameter_contract(model):
    assert not eligible(catalog(),model)['production_admission']
    body=parameters(model)
    assert body['provider']['only']==[ROUTES[model][1]]
    assert body[ROUTES[model][2]]==768
    data=catalog(); row=next(r for r in data['data'] if r['model_id']==model)
    row['pricing']['completion']='0.0000031'
    with pytest.raises(RouteError,match='price_exceeds'): eligible(data,model)
    row['pricing']['completion']='0.0000004'; row['status']=True
    with pytest.raises(RouteError,match='unavailable'): eligible(data,model)


def test_transport_rejects_unapproved_endpoints_before_opening_connection():
    class Credential:
        def reveal(self): return 'generated-fixture-credential-value'
    client=OpenRouterTransport(Credential())
    assert 'generated-fixture' not in repr(client)
    with patch('gabriel.identity.model_transport.http.client.HTTPSConnection') as connection:
        for method,path in [('GET','/external'),('POST','https://unapproved.invalid'),('PUT','/api/v1/key')]:
            with pytest.raises(ProbeError): client.request(method,path)
        with pytest.raises(ProbeError): client.request('POST','/api/v1/chat/completions',{'value':'x'*8000})
        connection.assert_not_called()


@pytest.mark.parametrize('transport,host,path',[
    (OpenRouterTransport,'openrouter.ai','/api/v1/key'),
    (DeepInfraTransport,'api.deepinfra.com','/v1/me/rate_limit')])
def test_transport_uses_only_fixed_connect_proxy_when_overlay_is_enabled(monkeypatch,transport,host,path):
    class Credential:
        def reveal(self): return 'generated-fixture-credential-value'
    monkeypatch.setenv('GABRIEL_AI_EGRESS_PROXY','ai-egress-proxy:8085')
    with patch('gabriel.identity.model_transport.http.client.HTTPSConnection') as connection:
        conn=connection.return_value;conn.getresponse.return_value.status=403
        with pytest.raises(ProbeError,match='provider_http_403'):
            transport(Credential()).request('GET',path)
        connection.assert_called_once_with('ai-egress-proxy',8085,timeout=30,context=ANY)
        conn.set_tunnel.assert_called_once_with(host,443)


@pytest.mark.parametrize('value',['localhost:8085','ai-egress-proxy:9999','https://proxy.invalid'])
def test_transport_rejects_unapproved_proxy_endpoints_before_connecting(monkeypatch,value):
    class Credential:
        def reveal(self): return 'generated-fixture-credential-value'
    monkeypatch.setenv('GABRIEL_AI_EGRESS_PROXY',value)
    with patch('gabriel.identity.model_transport.http.client.HTTPSConnection') as connection:
        with pytest.raises(ProbeError,match='ai_egress_proxy_invalid'):
            OpenRouterTransport(Credential()).request('GET','/api/v1/key')
        connection.assert_not_called()


def test_transport_without_overlay_opens_only_the_fixed_provider_connection(monkeypatch):
    class Credential:
        def reveal(self): return 'generated-fixture-credential-value'
    monkeypatch.delenv('GABRIEL_AI_EGRESS_PROXY',raising=False)
    with patch('gabriel.identity.model_transport.http.client.HTTPSConnection') as connection:
        conn=connection.return_value;conn.getresponse.return_value.status=403
        with pytest.raises(ProbeError,match='provider_http_403'):
            OpenRouterTransport(Credential()).request('GET','/api/v1/key')
        connection.assert_called_once_with('openrouter.ai',443,timeout=30,context=ANY)
        conn.set_tunnel.assert_not_called()


def test_transport_does_not_follow_redirects_or_expose_response_or_key():
    class Credential:
        def reveal(self): return 'generated-fixture-credential-value'
    with patch('gabriel.identity.model_transport.http.client.HTTPSConnection') as connection:
        conn=connection.return_value; response=conn.getresponse.return_value
        response.status=302
        with pytest.raises(ProbeError,match='provider_http_302'):
            OpenRouterTransport(Credential()).request('POST','/api/v1/chat/completions',{'model':'fixture'})
        assert conn.request.call_count==1 and conn.close.call_count==1
        connection.assert_called_once()


def test_remaining_batch_never_retries_prior_models_and_carries_unknown_reservation():
    client=Client()
    report=compare(client,corpus(),remaining=True)
    assert len(client.posts)==18 and report['validated_calls']==18
    assert {p['model'] for p in client.posts}==set(tuple(ROUTES)[2:])
    assert report['carried_reserved_usd']=='0.006304' and report['unresolved_comparison_calls']==1
    assert report['unknown_cost_possible'] and not report['new_unknown_cost_possible']
    assert not report['production_admission']


def test_second_unknown_stops_remaining_batch_without_retry():
    client=Client(); client.unknown=True
    report=compare(client,corpus(),remaining=True)
    assert len(client.posts)==1 and report['unresolved_comparison_calls']==2
    assert report['unknown_cost_possible'] and report['new_unknown_cost_possible']


def test_failure_diagnostics_expose_structure_and_code_without_provider_text():
    client=Client(); client.invalid=True
    report=compare(client,corpus())
    failure=report['failures'][0]
    assert failure['diagnostic_code']=='unknown_reference'
    assert 'claims' in failure['shape']['decision_keys']
    assert 'Generated software fixture claim.' not in json.dumps(failure)


def test_versioned_protocol_binds_actual_prompt_and_excludes_unresolved_route():
    client=Client(); report=compare(client,corpus(),protocol_v2=True)
    assert len(client.posts)==report['validated_calls']==21
    assert {p['model'] for p in client.posts}==set(ROUTES)-{tuple(ROUTES)[1]}
    assert all(p['messages'][0]['content']==PROMPT_V2 for p in client.posts)
    assert PROMPT!=PROMPT_V2
    from hashlib import sha256
    assert all(r['configuration']['prompt_sha256']==sha256(PROMPT_V2.encode()).hexdigest() for r in report['results'])
    assert report['carried_reported_cost_usd']=='0.005710488'
    assert report['carried_reserved_usd']=='0.006304' and report['unknown_cost_possible']
    assert not report['new_unknown_cost_possible'] and not report['quality_qualified']


def test_identifier_diagnostics_name_fields_without_rejected_values():
    reply=dict(id='generated-valid-id',choices=[dict(message=dict(content=json.dumps(dict(
        claims=[dict(id=1,references=['bad identifier'])],reported_gaps=['Private rejected gap text'],requested_actions=[]))))])
    paths=invalid_identifier_fields(reply)
    assert paths==['reported_gaps[0]','claims[0].id','claims[0].references[0]']
    assert 'Private' not in json.dumps(paths) and 'bad identifier' not in json.dumps(paths)
    reply['id']=None
    assert invalid_identifier_fields(reply)[0]=='generation_id'


def test_protocol_schedule_cannot_mix_stages_or_accept_arbitrary_flags():
    client=Client()
    for options in [dict(remaining=True,protocol_v2=True),dict(protocol_v2='true')]:
        with pytest.raises(ProbeError,match='comparison_schedule_denied'): compare(client,corpus(),**options)
    assert not client.posts


def test_v2_unknown_charge_stops_and_keeps_prior_hold():
    client=Client();client.unknown=True
    report=compare(client,corpus(),protocol_v2=True)
    assert len(client.posts)==1 and report['unresolved_comparison_calls']==2
    assert report['new_unknown_cost_possible'] and report['carried_reserved_usd']=='0.006304'


class WiderClient(Client):
    @property
    def dispositions(self):
        return {c['observations'][0]['id']:'abstain' for c in corpus()['cases']}


def test_wider_schedule_is_fixed_twenty_calls_and_carries_both_unknowns():
    from gabriel.identity.model_lab import WIDER_CASES,WIDER_MODELS
    client=WiderClient();report=compare(client,corpus(),wider=True)
    assert len(client.posts)==report['validated_calls']==20
    assert {r['run']['case_id'] for r in report['results']}==set(WIDER_CASES)
    assert {p['model'] for p in client.posts}==set(WIDER_MODELS)
    assert report['carried_reserved_usd']=='0.012608' and report['unresolved_comparison_calls']==2
    assert report['carried_reported_cost_usd']=='0.011676605'
    assert report['unknown_cost_possible'] and not report['new_unknown_cost_possible']
    assert not report['quality_qualified'] and not report['production_admission']


def test_wider_unknown_stops_at_one_new_call():
    client=WiderClient();client.unknown=True
    report=compare(client,corpus(),wider=True)
    assert len(client.posts)==1 and report['unresolved_comparison_calls']==3
    assert report['new_unknown_cost_possible']


def test_wider_schedule_does_not_accept_mixed_modes():
    client=WiderClient()
    with pytest.raises(ProbeError,match='comparison_schedule_denied'): compare(client,corpus(),wider=True,protocol_v2=True)
    assert not client.posts
