"""Exact prompts, minimization and qualification do not imply real-model quality."""
from copy import deepcopy
from uuid import uuid4

import pytest

from gabriel.identity import specialist_agents as agents
from gabriel.identity.service import AccessDenied,InvalidIdentityInput
from gabriel.identity.specialist_qualification import evaluate_agents,evaluation_configuration
from testing.gabriel_identity.test_specialist_analysis import CASES,document


def test_thirteen_role_specific_prompts_and_configuration_bindings():
    assert len({agents.prompt(role) for role in agents.ROLES})==13
    assert len({agents.digest(agents.configuration(role)) for role in agents.ROLES})==13
    for role in agents.ROLES:
        row=agents.readiness(role)
        assert row['ai_capable'] and not row['model_enabled'] and row['qualification']=='qualification_pending'
        assert evaluation_configuration(role,agents.DEFAULT_MODEL)['adapter_version']=='agent/'+row['configuration_digest']


@pytest.mark.parametrize('role,kind,data,expected,urgency',CASES)
def test_role_projection_retains_typed_semantics_without_private_identifiers(role,kind,data,expected,urgency):
    source=document(kind,data);before=deepcopy(source)
    projected=agents.project(source,role,uuid4(),[])
    wire=agents.canonical(projected['packet']).decode()
    for private in [source['case_id'],source['facts'][0]['id'],source['facts'][0]['evidence_id'],source['facts'][0]['entity_id']]:assert private not in wire
    projected_data=projected['packet']['observations'][0]['data']
    if kind=='forensic_artifact':
        assert projected_data['opaque_identifiers_supplied']==1 and 'artifact_digest' not in projected_data
    else:
        assert projected_data==data
    assert source==before
    assert projected['local_manifest']['lineage']['o1']['evidence_id']==source['facts'][0]['evidence_id']


def test_qualification_requires_all_roles_and_current_config():
    with pytest.raises(InvalidIdentityInput,match='all_registered'):evaluate_agents({})
    submitted={r:dict(model=agents.DEFAULT_MODEL,runtime_configuration_digest='0'*64,corpus={},runs=[],reviews=[]) for r in agents.ROLES}
    with pytest.raises(InvalidIdentityInput,match='stale_agent'):evaluate_agents(submitted)


def test_oversized_context_is_not_silently_truncated():
    source=document('activity',dict(category='network',outcome='observed',count=1000000))
    source['facts']=[dict(source['facts'][0],id=str(uuid4())) for _ in range(128)]
    with pytest.raises(AccessDenied,match='narrower_scope'):agents.project(source,'threat_hunting',uuid4(),[])


def test_per_role_qualification_rejects_full_size_simulated_model_evidence():
    from testing.gabriel_identity.test_model_evaluation import corpus,artifacts
    submitted={}
    for role in agents.ROLES:
        data=corpus();config=evaluation_configuration(role,agents.DEFAULT_MODEL)
        runs,reviews=artifacts(data,config)
        for run,review in zip(runs,reviews):
            run['generation_id']=role+'/'+run['generation_id']
            review['run_sha256']=agents.digest(run)
        submitted[role]=dict(model=agents.DEFAULT_MODEL,runtime_configuration_digest=agents.digest(agents.configuration(role)),corpus=data,runs=runs,reviews=reviews)
    report=evaluate_agents(submitted)
    assert report['automated_gate']=='fail' and not report['production_admission']
    assert len(report['roles'])==13 and all(row['completed']==20 for row in report['roles'].values())
    assert all(any(f['reason']=='fixture_is_not_model_evidence' for f in row['failures']) for row in report['roles'].values())


def test_provider_qualification_preserves_legacy_scope_and_rejects_unknown_routes():
    role=agents.ROLES[0]
    model='openai/gpt-oss-120b'
    legacy=evaluation_configuration(role,model)
    assert legacy==evaluation_configuration(role,model,'openrouter')
    direct=evaluation_configuration(role,model,'deepinfra')
    assert direct['provider']=='deepinfra' and 'provider' not in direct['parameters']
    assert direct['adapter_version']!=legacy['adapter_version']
    for provider in ('unknown',None,[]):
        with pytest.raises(InvalidIdentityInput,match='invalid_agent_qualification_route'):
            evaluation_configuration(role,model,provider)
    with pytest.raises(InvalidIdentityInput,match='invalid_agent_qualification_route'):
        evaluation_configuration(role,'openai/gpt-4.1-mini','deepinfra')


def test_mixed_provider_qualification_rejects_swaps_and_does_not_admit_fixtures():
    from gabriel.identity.model_evaluation import EvaluationError
    from testing.gabriel_identity.test_model_evaluation import corpus,artifacts
    model='openai/gpt-oss-120b'
    packets={}
    for i,role in enumerate(agents.ROLES):
        provider='openrouter' if i%2 else 'deepinfra'
        data=corpus()
        runs,reviews=artifacts(data,evaluation_configuration(role,model,provider))
        for run,review in zip(runs,reviews):
            run['generation_id']=role+'/'+run['generation_id']
            review['run_sha256']=agents.digest(run)
        packets[role]=dict(model=model,provider=provider,corpus=data,runs=runs,reviews=reviews,
                           runtime_configuration_digest=agents.digest(agents.configuration(role,model,provider)))
    report=evaluate_agents(packets)
    assert report['automated_gate']=='fail' and not report['production_admission']
    assert len(report['roles'])==13
    for role,row in report['roles'].items():
        assert row['completed']==20
        assert row['configuration_sha256']==agents.digest(evaluation_configuration(role,model,packets[role]['provider']))
        assert any(f['reason']=='fixture_is_not_model_evidence' for f in row['failures'])

    first=agents.ROLES[0]
    packets[first].pop('provider')
    with pytest.raises(InvalidIdentityInput,match='stale_agent_qualification_configuration'):
        evaluate_agents(packets)
    packets[first]['runtime_configuration_digest']=agents.digest(agents.configuration(first,model))
    with pytest.raises(EvaluationError,match='configuration_mismatch'):
        evaluate_agents(packets)


@pytest.mark.parametrize('role,kind,data,expected,urgency',CASES)
def test_current_evidence_with_partial_visibility_keeps_lineage(role,kind,data,expected,urgency):
    source=document(kind,data)
    first=source['facts'][0]
    latest=dict(first,id=str(uuid4()),evidence_id=str(uuid4()),event_time='2026-10-20T11:00:00.500Z')
    gap=document()['facts'][0]
    source['facts'].extend([gap,latest])
    before=deepcopy(source)
    config=agents.configuration(role)
    prepared=agents.project(source,role,uuid4(),[])
    rows=prepared['packet']['observations']
    assert [r['id'] for r in rows]==['o3','o1','o2']
    assert rows[0]['type']==kind and rows[2]['type']=='coverage'
    for row in rows:
        fact=source['facts'][int(row['id'][1:])-1]
        assert prepared['local_manifest']['lineage'][row['id']]['evidence_id']==fact['evidence_id']
    assert source==before
    for provider in ('groq','cloudflare'):
        cfg=agents.configuration(role,agents.DEFAULT_MODEL,provider)
        body=agents.provider_body(role,agents.DEFAULT_MODEL,cfg,prepared)
        instructions,observations=body['messages']
        assert instructions['content']==agents.prompt(role)
        assert '"disposition":"abstain"' not in instructions['content']
        assert agents.MISSIONS[role] in instructions['content']
        assert all(option in instructions['content'] for option in ('abstain','escalate','urgent_inconclusive','benign'))
        assert 'source-unavailable' in instructions['content']
        assert observations['content']==agents.canonical(prepared['packet']).decode()
        assert 'disposition' not in observations['content']
        assert len(agents.canonical(body))<=7000
        assert cfg['projection_version']==config['projection_version']=='specialist-facts-minimized-v2'


def test_tied_approval_conflict_and_duplicate_do_not_suppress_either_account():
    source=document('identity',dict(event='privilege_grant',authorized='yes'))
    first=source['facts'][0]
    denied=dict(first,id=str(uuid4()),evidence_id=str(uuid4()),
                data=dict(first['data'],authorized='no'))
    source['facts']+=[denied,dict(denied,id=str(uuid4()))]
    packet=agents.project(source,'identity_access',uuid4(),[])['packet']
    assert [r['data']['authorized'] for r in packet['observations']]==['yes','no','no']
    assert packet['corroboration']=='not_established'
    assert not packet['external_actions_authorized']
