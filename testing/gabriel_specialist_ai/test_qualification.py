"""Network-free test doubles. All test artifacts stay in disposable directories."""
from copy import deepcopy
from itertools import combinations_with_replacement
from uuid import uuid4
import pytest

import qualification as q
from test_approved_trial import Client


def source(role):
    sample = next(doc for name,doc in q.examples() if name==role)
    cases = []
    for i,states in enumerate(s for n in range(7) for s in combinations_with_replacement(['available','stale','missing'], n)):
        if i==60:
            break
        doc = deepcopy(sample)
        for state in states:
            extra = dict(doc['facts'][0], id=str(uuid4()),type='coverage',data={'state':state})
            doc['facts'].append(extra)
        kind, decision = [('attack','escalate'),('benign','benign'),('visibility','abstain')][i%3]
        cases.append(dict(id=f'id-{i}',family=f'fixture-{i}',document=doc,critical=kind=='attack',
            split='development' if i<30 else 'validation' if i<40 else 'held_out',
            gaps=['source-unverified'],label=dict(acceptable_decisions=[decision],rationale='private label'),
            **{'class':kind}))
    return dict(provenance=dict(kind='generated_lab',rights='test',reference='fixture'),cases=cases)


def test_preview():
    rows = q.preview()['examples']
    assert len(rows)==26 and len({r['role'] for r in rows})==13
    for row in rows:
        doc = row['document']
        body,_ = q.request(row['role'],doc)
        raw = q.ev.canonical(body)
        for value in [doc['case_id'],doc['facts'][0]['evidence_digest'],doc['facts'][0]['id']]:
            assert value.encode() not in raw
        assert q.ev.digest(body)==row['body_sha256']


def test_seal():
    manifest = {'a':1}
    seal = dict(manifest_sha256=q.ev.digest(manifest),analyst_id='test',reviewed_at='2025-01-01T00:00:00Z',
        rights_checked=True,independent_selection=True,labels_reviewed=True,provider_sharing_approved=True)
    q.check_seal(seal,manifest,q.ev.digest(seal))
    for other in [dict(seal,rights_checked=False),dict(seal,analyst_id=''),dict(seal,reviewed_at='')]:
        with pytest.raises(ValueError):
            q.check_seal(other,manifest,q.ev.digest(other))
    with pytest.raises(ValueError):
        q.check_seal(seal,{},q.ev.digest(seal))
    with pytest.raises(ValueError):
        q.check_seal(seal,manifest,'bad')


def test_duplicate():
    data=source('alert_triage')
    data['cases'][0]['document']=data['cases'][-1]['document']
    with pytest.raises(ValueError,match='duplicate_scenario'):
        q.prepare('alert_triage',data)


@pytest.mark.parametrize('mode',['unknown','badref','illegal','overcharge','repeat','low','daily'])
def test_fail_closed(tmp_path,mode):
    client=Client()
    client.mode=mode
    client.low=mode=='low'
    client.daily=0.45 if mode=='daily' else 0
    packet,bodies=q.prepare('alert_triage',source('alert_triage'))
    with pytest.raises((q.ev.EvaluationError,q.agents.ProbeError)):
        q.execute(client,tmp_path,'alert_triage',packet,bodies,'hash')
    assert len(client.posts)==(0 if mode in ['low','daily'] else 1)
    with pytest.raises(FileExistsError):
        q.execute(client,tmp_path,'alert_triage',packet,bodies,'hash')


def test_full_offline_workflow(tmp_path):
    for role in q.ROLES:
        q.save(tmp_path/(role+'.json'),source(role))
    packets,batches,manifest=q.plan(tmp_path)
    assert manifest['maximum_usd']=='1.639040'
    client=Client()
    for role in q.ROLES:
        q.execute(client,tmp_path,role,packets[role],batches[role],'hash')
        directory=tmp_path/('run-'+role)
        rows=q.ev.load_json(directory/'worksheet.json')
        assert len(rows)==20 and all(row['reviewer_id']=='' for row in rows)
        q.save(directory/'reviews.json',[])
    assert len(client.posts)==260
    assert b'private label' not in q.ev.canonical(client.posts)
    report=q.score(tmp_path,deepcopy(packets),batches,'hash')
    assert report['automated_gate']=='fail' and not report['production_admission']
    assert q.Decimal(report['provider_reported_usd'])==q.Decimal('.052')
    costs={f'fixture-{i}':'0.0002' for i in range(1,261)}
    q.save(tmp_path/'billing.json',costs)
    checked=q.score(tmp_path,deepcopy(packets),batches,'hash')
    assert checked['ledger_sha256']==q.ev.digest(costs)
    (tmp_path/'billing.json').write_text('{}')
    with pytest.raises(ValueError,match='billing_discrepancy'):
        q.score(tmp_path,deepcopy(packets),batches,'hash')
    receipt=directory/'0.json'
    receipt.write_text(receipt.read_text().replace('abstain','benign'))
    with pytest.raises(ValueError,match='receipt_changed'):
        q.score(tmp_path,packets,batches,'hash')


@pytest.mark.parametrize('leak',['category','presence'])
def test_reject_shortcut_even_when_examples_are_distinct(leak):
    cases=[]
    for i in range(60):
        label=['attack','visibility','benign'][i%3]
        def record(kind, value):
            return dict(content=q.ev.canonical(dict(type=kind,entity='e1',data=dict(value=value))))
        obs=[record('signal',i),record('status',i%3 if leak=='category' else i%2)]
        if leak=='presence' and label=='visibility':
            obs.append(record('coverage','missing'))
        cases.append({'class':label,'observations':obs})
    with pytest.raises(ValueError,match='single_field_class_leakage'):
        q.check_shortcuts(cases)


def test_same_family_cannot_cross_partitions_between_roles(tmp_path):
    for i,role in enumerate(q.ROLES):
        data=source(role)
        if i==1:
            data['cases'][0]['family'],data['cases'][40]['family']='fixture-40','fixture-0'
        q.save(tmp_path/(role+'.json'),data)
    with pytest.raises(ValueError,match='cross_role_family_leakage'):
        q.plan(tmp_path)
