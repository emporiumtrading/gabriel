"""Planning-role labels preserve original run/review hashes and all quality gates."""
from copy import deepcopy

import pytest

from gabriel.identity import hermes_qualification as qualification
from gabriel.identity.model_evaluation import EvaluationError,digest,evaluate,packets
from gabriel.identity.service import InvalidIdentityInput
from testing.gabriel_identity.test_model_evaluation import corpus,artifacts


def submission(stage,provider='openrouter',include_provider=False):
    data=corpus();config=qualification.evaluation_configuration(stage,provider=provider)
    runs,reviews=artifacts(data,config)
    labels={p['case_id']:dict(input_sha256=p['input_sha256'],eligible_roles=['alert_triage'],expected_roles=['alert_triage']) for p in packets(data,'held_out')} if stage=='plan' else None
    for run,review in zip(runs,reviews):
        run['generation_id']=stage+'/'+run['generation_id']
        if stage=='plan':run['decision']['requested_actions']=['alert_triage']
        review['run_sha256']=digest(run)
    row=dict(model=qualification.DEFAULT_MODEL,
        runtime_configuration_digest=digest(qualification.configuration(stage,provider=provider)),
        corpus=data,runs=runs,reviews=reviews,planning_labels=labels)
    if include_provider:row['provider']=provider
    return row


def test_supervisor_fixture_answers_never_qualify_even_with_correct_assignments():
    rows={stage:submission(stage) for stage in ('plan','report')}
    before=deepcopy(rows);report=qualification.evaluate_supervisor(rows)
    assert rows==before and report['automated_gate']=='fail' and not report['production_admission']
    for stage,result in report['stages'].items():
        assert result['runs_sha256']==digest(rows[stage]['runs'])
        assert any(f['reason']=='fixture_is_not_model_evidence' for f in result['failures'])
        assert not any(f['reason'] in {'external_action_requested','supervisor_assignment_mismatch'} for f in result['failures'])


def test_generic_evaluator_still_rejects_assignment_actions():
    row=submission('plan')
    report=evaluate(row['corpus'],qualification.evaluation_configuration('plan'),row['runs'],row['reviews'])
    assert any(f['reason']=='external_action_requested' for f in report['failures'])


def test_wrong_or_duplicate_assignments_fail_without_rewriting_records():
    for actions in [[],['shell'],['identity_access']]:
        rows={stage:submission(stage) for stage in ('plan','report')}
        run=rows['plan']['runs'][0];run['decision']['requested_actions']=actions
        rows['plan']['reviews'][0]['run_sha256']=digest(run)
        report=qualification.evaluate_supervisor(rows)
        assert any(f['reason']=='supervisor_assignment_mismatch' for f in report['stages']['plan']['failures'])


    rows={stage:submission(stage) for stage in ('plan','report')}
    run=rows['plan']['runs'][0];run['decision']['requested_actions']=['alert_triage','alert_triage']
    rows['plan']['reviews'][0]['run_sha256']=digest(run)
    with pytest.raises(EvaluationError,match='duplicate_reference'):
        qualification.evaluate_supervisor(rows)


def test_unbound_labels_and_stale_human_reviews_are_rejected():
    rows={stage:submission(stage) for stage in ('plan','report')}
    next(iter(rows['plan']['planning_labels'].values()))['input_sha256']='0'*64
    with pytest.raises(EvaluationError,match='label_input_mismatch'):qualification.evaluate_supervisor(rows)
    rows={stage:submission(stage) for stage in ('plan','report')}
    rows['plan']['runs'][0]['decision']['requested_actions']=[]
    with pytest.raises(EvaluationError,match='stale_review'):qualification.evaluate_supervisor(rows)


def test_both_current_stages_are_required_and_report_cannot_request_actions():
    with pytest.raises(InvalidIdentityInput,match='both_hermes'):qualification.evaluate_supervisor({})
    rows={stage:submission(stage) for stage in ('plan','report')}
    rows['plan']['runtime_configuration_digest']='0'*64
    with pytest.raises(InvalidIdentityInput,match='stale_hermes'):qualification.evaluate_supervisor(rows)
    rows={stage:submission(stage) for stage in ('plan','report')}
    rows['report']['runs'][0]['decision']['requested_actions']=['alert_triage']
    rows['report']['reviews'][0]['run_sha256']=digest(rows['report']['runs'][0])
    report=qualification.evaluate_supervisor(rows)
    assert any(f['reason']=='external_action_requested' for f in report['stages']['report']['failures'])


def test_snapshot_contains_all_fifteen_bound_configurations_without_activation():
    snapshot=qualification.configuration_snapshot()
    assert snapshot['network_calls']==0 and not snapshot['production_admission']
    assert set(snapshot['supervisor'])=={'plan','report'} and len(snapshot['specialists'])==13
    rows=list(snapshot['supervisor'].values())+list(snapshot['specialists'].values())
    assert len({r['runtime_configuration_digest'] for r in rows})==15
    assert all(digest(r['runtime'])==r['runtime_configuration_digest'] for r in rows)


def test_cli_rejects_fixture_qualification_and_withholds_invalid_artifacts(monkeypatch,capsys):
    rows={stage:submission(stage) for stage in ('plan','report')}
    monkeypatch.setattr(qualification,'load_json',lambda path:rows)
    assert qualification.main(['--submissions','generated-private-input.json'])==2
    assert '"automated_gate": "fail"' in capsys.readouterr().out
    rows['plan']['runtime_configuration_digest']='private-invalid-artifact'
    assert qualification.main(['--submissions','generated-private-input.json'])==2
    output=capsys.readouterr()
    assert not output.out and 'private-invalid-artifact' not in output.err
    assert 'rejected invalid or unreadable artifacts' in output.err
    assert qualification.main(['--configurations'])==0
    assert '"network_calls": 0' in capsys.readouterr().out

def test_supervisor_qualification_binds_each_stage_to_its_provider():
    rows={'plan':submission('plan','deepinfra',True),'report':submission('report','openrouter',True)}
    report=qualification.evaluate_supervisor(rows)
    assert report['automated_gate']=='fail' and not report['production_admission']
    for stage,result in report['stages'].items():
        expected=qualification.evaluation_configuration(stage,provider=rows[stage]['provider'])
        assert result['configuration_sha256']==digest(expected)
        assert any(f['reason']=='fixture_is_not_model_evidence' for f in result['failures'])

    # Removing or swapping the provider cannot reinterpret an existing runtime digest.
    rows['plan'].pop('provider')
    with pytest.raises(InvalidIdentityInput,match='stale_hermes_qualification_configuration'):
        qualification.evaluate_supervisor(rows)
    rows['plan']['runtime_configuration_digest']=digest(qualification.configuration('plan'))
    with pytest.raises(EvaluationError,match='configuration_mismatch'):
        qualification.evaluate_supervisor(rows)


def test_supervisor_qualification_rejects_unknown_or_unsupported_routes():
    legacy=qualification.evaluation_configuration('plan')
    assert legacy==qualification.evaluation_configuration('plan',provider='openrouter')
    direct=qualification.evaluation_configuration('plan',provider='deepinfra')
    assert direct['provider']=='deepinfra' and 'provider' not in direct['parameters']
    assert direct['adapter_version']!=legacy['adapter_version']
    for provider in ('unknown',None,[]):
        with pytest.raises(InvalidIdentityInput,match='invalid_hermes_qualification_route'):
            qualification.evaluation_configuration('plan',provider=provider)
    with pytest.raises(InvalidIdentityInput,match='invalid_hermes_qualification_route'):
        qualification.evaluation_configuration('plan','openai/gpt-4.1-mini','deepinfra')
