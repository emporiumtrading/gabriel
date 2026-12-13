"""Persist generated browser evidence through normal case/specialist services in a disposable DB."""
from hashlib import sha256
import json
from pathlib import Path
import secrets
import sys
from uuid import uuid4
from hunt_fixture import approve_generated_hunts

from gabriel.identity.cases import CaseService
from gabriel.identity.cli import read_secret
from gabriel.identity.evidence_store import EvidenceKeys, LocalEvidenceStore, canonical
from gabriel.identity.service import IdentityService, provision_organization
from gabriel.identity.specialist_analysis_runs import run
from gabriel.identity.specialist_contracts import ROLES
from gabriel.identity.specialists import get_run, list_runs
from gabriel.identity.operations import attention_queue, organization_report, review_signals
from gabriel.identity.attack_pattern_runs import run_next
from gabriel.identity.case_workflow import discover_supplied_entity_key_candidates, record_triage


def verify_operations(service,token,state):
    queue=review_signals(service,token)
    assert [row['run_id'] for row in queue['rows']]==[state['attack_id']]
    assert queue['rows'][0]['input_id']==state['events_id'] and not queue['unverifiable']
    notices=attention_queue(service,token)['rows']
    assert len(notices)==1 and notices[0]['kind']=='hunt' and notices[0]['item']==state['attack_id']
    report=organization_report(service,token,7)
    assert report['sha256']==sha256(canonical(report['report'])).hexdigest()
    assert report['report']['period']['local_reviews']==1
    assert report['report']['current']['open_cases']['unassessed']==1
    assert state['case_id'] not in json.dumps(report)
    record_triage(service,token,state['case_id'],0,state['source_id'],'routine','unknown','low','Generated unrelated input')
    assert len(review_signals(service,token)['rows'])==1
    record_triage(service,token,state['case_id'],1,state['events_id'],'elevated','unknown','low','Generated linked review')
    assert not review_signals(service,token)['rows']
    notices=attention_queue(service,token)['rows']
    assert len(notices)==1 and notices[0]['kind']=='triage' and notices[0]['priority']=='elevated'

    second=service.create_case(token,'Generated alias comparison')
    opaque=str(uuid4())
    identity=str(uuid4())
    for index,case_id in enumerate((state['case_id'],str(second['id']))):
        source=service.acquire(token,case_id,uuid4(),'Generated source '+str(index),'Generated session receipt',approved=True)
        stamp='2026-01-01T00:00:00Z'
        fact=dict(id=str(uuid4()),entity_id=str(uuid4()),type='identity_session',event_time=stamp,
                  evidence_id=str(source['id']),evidence_digest=source['digest'],
                  data=dict(session_id=opaque,device='known',mfa='yes',outcome='success'))
        if not index:
            fact['entity_id']=identity
        facts=[fact]
        if index:
            for minutes in (15,16):
                facts.append(dict(id=str(uuid4()),entity_id=identity,type='identity_lifecycle',
                    event_time=f'2026-01-01T00:{minutes}:00Z',evidence_id=str(source['id']),evidence_digest=source['digest'],
                    data=dict(event='move',approved='yes',state='active')))
        document=dict(version='specialist-facts-v1',case_id=case_id,as_of='2026-01-01T00:16:00Z',facts=facts)
        service.acquire(token,case_id,uuid4(),canonical(document).decode(),'Generated alias report',approved=True)
    leads=discover_supplied_entity_key_candidates(service,token)
    shared=[item for item in leads['candidates'] if item['kind']=='session']
    assert len(shared)==1 and shared[0]['different_reported_aliases']
    assert shared[0]['distinct_source_contents']==2 and shared[0]['windows_overlap']
    assert opaque not in json.dumps(leads)
    assert identity not in json.dumps(leads)
    assert len(leads['timelines'])==1 and leads['timelines'][0]['seconds_apart']==900
    assert [event['fact_type'] for event in leads['timelines'][0]['events']]==['identity_session','identity_lifecycle']
    print('PASS: restored hunt queue, input-specific triage, aggregate counts and source-linked alias leads')


def main():
    root=Path('/output');state_path=Path('/state/session.json')
    app=read_secret('/run/demo/app_dsn')
    service=CaseService(app,LocalEvidenceStore(Path('/objects'),EvidenceKeys.from_file('/run/demo/evidence-keyring.json')))
    if sys.argv[1]=='before':
        password=secrets.token_urlsafe(32)
        org,_=provision_organization(read_secret('/run/secrets/owner_dsn'),'Generated presentation lab','demo-owner',password)
        token=IdentityService(app).login(org,'demo-owner',password).token
        approve_generated_hunts(service,org,token,'authentication-risk')
        case=service.create_case(token,'Generated Wazuh browser replay demonstration')
        case['id']=str(case['id'])
        raw=(root/'browser.json').read_bytes()
        original=service.acquire(token,case['id'],uuid4(),raw.decode(),'Generated Wazuh browser report',approved=True)
        original['id']=str(original['id'])
        document=json.loads((root/'specialist-demo.json').read_text())['facts']
        document['case_id']=case['id']
        for fact in document['facts']:
            fact['evidence_id']=original['id'];fact['evidence_digest']=sha256(raw).hexdigest()
        facts=service.acquire(token,case['id'],uuid4(),canonical(document).decode(),'Generated replay typed facts',approved=True,parent_id=original['id'])
        facts['id']=str(facts['id'])
        security=json.loads((root/'specialist-demo.json').read_text())['security_events']
        security['case_id']=case['id']
        for event in security['events']:
            event['evidence_id']=original['id'];event['evidence_digest']=sha256(raw).hexdigest()
        events=service.acquire(token,case['id'],uuid4(),canonical(security).decode(),
            'Generated replay native event projection',approved=True,parent_id=original['id'])
        attack_request=str(uuid4())
        attack=run_next(service,token,case['id'],attack_request)
        assert attack['packet']['input_evidence_id']==str(events['id'])
        assert attack['packet']['hunt_playbook']['id']=='authentication-risk'
        assert attack['result']['unique_event_count']==12
        assert [item['family'] for item in attack['result']['findings']]==['brute_force']
        requests={role:str(uuid4()) for role in ROLES}
        results={role:run(service,token,case['id'],requests[role],role,facts['id']) for role in ROLES}
        state=dict(org=str(org),password=password,case_id=case['id'],source_id=original['id'],facts_id=facts['id'],
            source_digest=sha256(raw).hexdigest(),requests=requests,
            events_id=str(events['id']),attack_request=attack_request,
            attack_id=attack['id'],attack_digest=attack['result_digest'],
            runs={role:dict(id=row['id'],result_digest=row['result_digest']) for role,row in results.items()})
        with state_path.open('x') as stream: json.dump(state,stream)
        state_path.chmod(0o600)
        assert len(list_runs(service,token,case['id'])['runs'])==13
        print('PASS: generated case, encrypted browser evidence and thirteen specialist receipts persisted')
    else:
        state=json.loads(state_path.read_text())
        token=IdentityService(app).login(state['org'],'demo-owner',state['password']).token
        assert sha256(service.read_evidence(token,state['source_id']).reveal()).hexdigest()==state['source_digest']
        saved={}
        for role,expected in state['runs'].items():
            row=get_run(service,token,state['case_id'],expected['id'])
            assert row['result_digest']==expected['result_digest'] and row['role']==role and not row['grants_authority']
            replay=run(service,token,state['case_id'],state['requests'][role],role,state['facts_id'])
            assert replay['id']==row['id'] and replay['result_digest']==row['result_digest']
            saved[role]=dict(id=row['id'],result_digest=row['result_digest'],assessment=row['result']['incident_assessment'])
        assert len(list_runs(service,token,state['case_id'])['runs'])==13
        attack=service.get_attack_review(token,state['case_id'],state['attack_id'])
        assert attack['result_digest']==state['attack_digest'] and not attack['grants_authority']
        repeated=run_next(service,token,state['case_id'],state['attack_request'])
        assert repeated['id']==attack['id'] and repeated['result_digest']==attack['result_digest']
        assert run_next(service,token,state['case_id'],uuid4()) is None
        assert attack['result']['unique_event_count']==12
        assert len(service.list_attack_reviews(token,state['case_id'])['runs'])==1
        verify_operations(service,token,state)
        result=dict(status='PASS',database_persisted=True,physical_database_restart_verified=True,
            attack_review_restart_verified=True,attack_review_replay_verified=True,
            observed_event_count=12,attack_review_id=attack['id'],attack_review_digest=attack['result_digest'],
            receipt_replay_verified=True,specialist_count=13,case_id=state['case_id'],source_digest=state['source_digest'],
            specialists=saved,source_verified=False,model_enabled=False,production_ready=False,
            gabriel_scoped_browser_capture=False)
        (root/'persisted-demo.json').write_text(json.dumps(result,sort_keys=True)+'\n')
        page=root/'presentation.html'
        page.write_text(page.read_text().replace('</table>','</table><h2>Persistence check: passed</h2><p>Generated case, encrypted evidence and all thirteen specialist receipts survived a physical PostgreSQL restart. Repeating the same requests returned the same receipts without duplicate runs.</p>').replace('Database persistence and Gabriel’s scoped browser integration remain separate acceptance gates.','The generated case persistence check passed. Gabriel’s scoped browser integration remains a separate acceptance gate.'))
        print('PASS: decrypted evidence and all thirteen replayable receipts survived physical PostgreSQL restart')


if __name__=='__main__': main()
