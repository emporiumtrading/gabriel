"""Real Hermes SDK/service, PostgreSQL, keys and specialist loops; no paid calls."""
import json
import os
from threading import Event
from uuid import uuid4

import pytest

from gabriel.identity import hermes_bridge as bridge,hermes_supervisor as hermes,model_routes,model_worker
from gabriel.identity.service import AccessDenied,AuthenticationDenied,InvalidIdentityInput,connection
from testing.gabriel_identity.test_identity_integration import tenant,owner_connection
from testing.gabriel_identity.test_browser_monitoring_integration import database
from testing.gabriel_identity.test_cases_integration import cases,case,evidence
from testing.gabriel_identity.test_specialist_analysis_integration import intake
from testing.gabriel_identity.test_specialist_agents_integration import setup

pytestmark=pytest.mark.integration


@pytest.fixture(autouse=True)
def native_runtime():
    try:assert bridge.health()['status']=='ready'
    except (AccessDenied,AssertionError):
        if os.environ.get('GABRIEL_REQUIRE_HERMES')=='1':pytest.fail('required_native_hermes_service_missing')
        pytest.skip('private native Hermes service required')


@pytest.fixture
def supervision(setup,monkeypatch):
    base=setup['client']
    class Client(base):
        selected=['incident_scoping','identity_access'];hermes_callback=None
        def request(self,method,path,payload=None):
            packet=json.loads(payload['messages'][1]['content']) if method=='POST' else {}
            if 'stage' not in packet:return super().request(method,path,payload)
            setup['posts'].append(payload)
            if type(self).hermes_callback:type(self).hermes_callback()
            row=dict(disposition='abstain',claims=[dict(id='claim-1',statement='The supplied identity assertion requires independent review.',references=['o1'])],
                alternatives=['Authorized administrative activity is possible.'],contradictions=['No independent corroboration supplied.'],
                uncertainty=['Partial source assertions remain unverified.'],reported_gaps=['source-unverified'],
                requested_actions=list(type(self).selected) if packet['stage']=='plan' else [])
            return dict(id='fixture-hermes-'+packet['stage'],model=hermes.DEFAULT_MODEL,provider='Cerebras',
                choices=[dict(finish_reason='stop',message=dict(content=json.dumps(row)))],usage=dict(prompt_tokens=1000,completion_tokens=200,cost=.0002))
    monkeypatch.setattr(model_worker,'OpenRouterTransport',Client)
    monkeypatch.setattr(model_routes,'PRODUCTION_CONFIGURATIONS',model_routes.PRODUCTION_CONFIGURATIONS|frozenset(hermes.digest(hermes.configuration(s)) for s in ('plan','report')))
    setup['hermes_client']=Client
    return setup


def begin(cases,case,holder,supervision,request=None,question=None,background=False):
    return hermes.start(cases,supervision['vault'],supervision['token'],case['id'],request or uuid4(),holder['id'],approved=True,analyst_question=question,background=background)


def test_native_runtime_preserves_exact_request_and_response_without_credentials():
    messages=[dict(role='system',content='Return only the supplied generated JSON.'),dict(role='user',content='Generated offline fixture.')]
    assert bridge.prepare(hermes.DEFAULT_MODEL,messages)==messages
    result=bridge.turn(hermes.DEFAULT_MODEL,messages,'{"selected_roles":[]}')
    assert result['native_turns']==1 and result['answer']=='{"selected_roles":[]}'
    assert set(result)=={'version','upstream','messages','answer','native_turns'}


def test_preflight_rejects_unqualified_supervisor_before_any_inference(tenant,cases,case,evidence,setup):
    _,holder=intake(tenant,cases,case,evidence)
    status=hermes.preflight(cases,setup['vault'],setup['token'],case['id'],holder['id'])
    assert not status['ready'] and status['required'] and status['model_calls']==0
    assert next(c for c in status['checks'] if c['check']=='exact_supervisor_and_specialist_qualification')['status']=='blocked'
    with pytest.raises(AccessDenied,match='preflight_blocked'):hermes.start(cases,setup['vault'],setup['token'],case['id'],uuid4(),holder['id'],approved=True)
    assert not setup['posts']


def test_ai_sharing_consent_is_required_before_run_creation(tenant,cases,case,evidence,setup):
    _,holder=intake(tenant,cases,case,evidence)
    with pytest.raises(AccessDenied,match='hermes_ai_export_consent_required'):
        hermes.start(cases,setup['vault'],setup['token'],case['id'],uuid4(),holder['id'],approved=False)
    assert not setup['posts']
    with connection(cases._dsn) as conn:
        p=cases._human(conn,setup['token'])
        assert conn.execute('SELECT count(*) AS n FROM gabriel_identity.ai_sharing_consents WHERE organization_id=%s',(p.organization_id,)).fetchone()['n']==0


def test_hermes_plans_delegates_two_independent_agents_reports_and_replays(tenant,cases,case,evidence,supervision):
    doc,holder=intake(tenant,cases,case,evidence,'identity',dict(event='mfa_disabled',authorized='no'))
    request=uuid4();question='Which identity evidence supports the alert, and what remains uncertain?'
    result=begin(cases,case,holder,supervision,request,question)
    assert result['state']=='hermes_completed_requires_review' and result['required']
    assert result['delegated_roles']==['incident_scoping','identity_access'] and len(result['agents'])==2
    assert len(supervision['posts'])==6 and all(x['result']['state']=='completed_requires_review' for x in result['agents'])
    packets=[json.loads(p['messages'][1]['content']) for p in supervision['posts']]
    assert packets[0]['stage']=='plan' and packets[-1]['stage']=='report'
    assert packets[-1]['analyst_question']==question and 'analyst_question' not in packets[0]
    assert [p['role'] for p in packets if 'role' in p]==['incident_scoping','incident_scoping','identity_access','identity_access']
    assert [x['role'] for x in packets[-1]['specialist_progress']]==result['delegated_roles']
    assert all(x['state']=='completed_requires_review' and x['assessment']==dict(disposition='abstain',references=['o1'],provenance='unreviewed_model_assessment',independent_corroboration=False) for x in packets[-1]['specialist_progress'])
    wire=json.dumps(supervision['posts'])
    for private in [supervision['secret'],str(case['id']),str(evidence['id']),doc['facts'][0]['id']]:assert private not in wire
    with connection(cases._dsn) as conn:
        p=cases._human(conn,supervision['token'])
        jobs=conn.execute('SELECT supervisor_run_id FROM gabriel_identity.specialist_agent_jobs WHERE organization_id=%s',(p.organization_id,)).fetchall()
        assert len(jobs)==2 and {str(j['supervisor_run_id']) for j in jobs}=={result['run_id']}
        reservations=conn.execute('SELECT DISTINCT investigation_id FROM gabriel_identity.model_reservations WHERE organization_id=%s',(p.organization_id,)).fetchall()
        assert len(reservations)==1
        consent=conn.execute('SELECT * FROM gabriel_identity.ai_sharing_consents WHERE organization_id=%s AND run_id=%s',(p.organization_id,result['run_id'])).fetchone()
        assert consent['granted_by']==p.user_id and consent['consent_version']=='hermes-ai-sharing-v1'
        assert consent['case_id']==case['id'] and consent['revoked_at'] is None
        assert consent['consent_scope']['case_id']==str(case['id'])
        assert consent['consent_scope']['input_evidence_id']==str(holder['id'])
        assert consent['consent_scope']['analysis']=='minimized_case_evidence'
        assert len(consent['scope_digest'])==64
        grants=conn.execute("SELECT count(*) AS n FROM gabriel_identity.audit_events WHERE organization_id=%s AND event='hermes.ai_sharing_consent_granted' AND target_id=%s",(p.organization_id,result['run_id'])).fetchone()['n']
        assert grants==1
    history=hermes.history(cases,supervision['token'],case['id'])
    turn=next(row for row in history if row['id']==result['run_id'])
    assert turn['question']==question and turn['state']=='completed'
    assert turn['report_answer_evidence_id']==result['report_answer_evidence_id']
    assert turn['activity']['delegated_roles']==result['delegated_roles']
    assert {row['state'] for row in turn['activity']['specialists']}=={'completed_requires_review'}
    assert begin(cases,case,holder,supervision,request)['state']=='hermes_completed_requires_review'
    assert len(supervision['posts'])==6
    for key in ['plan_answer_evidence_id','report_answer_evidence_id']:
        assert json.loads(cases.read_evidence(supervision['token'],result[key]).reveal())['result']['decision']['disposition']=='abstain'


def test_case_chat_and_activity_render_saved_supervisor_and_specialist_state(tenant,cases,case,evidence,supervision,server):
    cookie,_,_=connect(server)
    _,holder=intake(tenant,cases,case,evidence,'identity',dict(event='mfa_disabled',authorized='no'))
    question='Which identity evidence supports this alert?'
    result=begin(cases,case,holder,supervision,question=question)
    base='/cases/'+str(case['id'])+'/gabriel'
    code,chat,_=call(server,base,cookie=cookie)
    assert code==200 and question in chat and 'Gabriel’s case-scoped response' in chat
    code,activity,_=call(server,base+'/activity',cookie=cookie)
    assert code==200
    assert 'http-equiv="refresh"' not in activity
    assert 'id="live-updates" aria-pressed="false"' in activity
    assert 'Live updates paused.' in activity and 'Refresh activity' in activity
    assert 'incident scoping' in activity and 'identity access' in activity
    assert 'completed requires review' in activity and 'Not assigned for this evidence scope' in activity
    assert result['report_answer_evidence_id'] in chat and result['run_id'] in activity
    code,overview,_=call(server,'/operations',cookie=cookie)
    assert code==200 and base+'/activity/run/'+result['run_id'] in overview
    assert '>Completed</a>' in overview and question not in overview


def test_run_history_search_paginates_and_rejects_cross_case_cursors(tenant,cases,case,evidence,supervision):
    with owner_connection(tenant.db) as conn:
        for _ in range(33):
            run_id,request_id=uuid4(),uuid4()
            conn.execute('''INSERT INTO gabriel_identity.coordinator_runs
                (organization_id,id,case_id,request_id,requested_by,plan_version,source_digest,max_steps,input_evidence_id,expires_at)
                VALUES (%s,%s,%s,%s,%s,'local-specialist-coordinator-v2',%s,13,%s,clock_timestamp()+interval '10 minutes')''',
                (tenant.org,run_id,case['id'],request_id,tenant.owner,'0'*64,evidence['id']))
            conn.execute('''INSERT INTO gabriel_identity.hermes_runs
                (organization_id,run_id,input_evidence_id,model,specialist_model,key_scope,selected_leases,
                 analyst_question,state,activity)
                VALUES (%s,%s,%s,'test-model-history','test-model-specialist','personal','{}',
                    'Generated history row','completed','{}'::jsonb)''',
                (tenant.org,run_id,evidence['id']))
    first=hermes.history_page(cases,supervision['token'],case['id'],search='test-model')
    assert len(first['runs'])==32 and first['next_after'] and first['truncated']
    second=hermes.history_page(cases,supervision['token'],case['id'],search='test-model',after=first['next_after'])
    assert len(second['runs'])==1 and second['next_after'] is None
    other=cases.create_case(tenant.token,'Generated other run-history case')
    with pytest.raises(AccessDenied,match='hermes_history_cursor_not_accessible'):
        hermes.history_page(cases,supervision['token'],other['id'],after=first['next_after'])
    with pytest.raises(InvalidIdentityInput,match='invalid_hermes_history_search'):
        hermes.history_page(cases,supervision['token'],case['id'],search='x'*81)


def test_background_investigation_returns_before_supervisor_finishes(tenant,cases,case,evidence,supervision,monkeypatch):
    _,holder=intake(tenant,cases,case,evidence,'identity',dict(event='mfa_disabled',authorized='no'))
    started=Event()
    monkeypatch.setattr(hermes,'resume',lambda *args:started.set())
    result=begin(cases,case,holder,supervision,background=True)
    assert result['state']=='hermes_investigation_queued'
    assert started.wait(timeout=2)
    row=next(item for item in hermes.history(cases,supervision['token'],case['id']) if item['id']==result['run_id'])
    assert row['question'] is None and row['state']=='queued'


def test_shared_call_cap_stops_extra_specialist_work_and_reports_partial_state(tenant,cases,case,evidence,supervision):
    _,holder=intake(tenant,cases,case,evidence,'identity',dict(event='mfa_disabled',authorized='no'))
    supervision['hermes_client'].selected=['incident_scoping','threat_hunting','identity_access']
    result=begin(cases,case,holder,supervision)
    assert result['state']=='hermes_bounded_investigation_requires_review'
    assert result['report_answer_evidence_id'] is None and len(supervision['posts'])==6
    assert result['agents'][-1]['result']['state']=='budget_or_call_limit_reached'


@pytest.mark.parametrize('change',['key_revoke','logout','stop'])
def test_revocation_during_hermes_inference_suppresses_result_and_child_dispatch(tenant,cases,case,evidence,supervision,change):
    _,holder=intake(tenant,cases,case,evidence,'identity',dict(event='mfa_disabled',authorized='no'))
    def revoke():
        if change=='key_revoke':supervision['personal'].revoke(supervision['token'])
        elif change=='logout':cases.logout(supervision['token'])
        else:hermes.stop(cases,supervision['token'],hermes.history(cases,supervision['token'],case['id'])[0]['id'])
    supervision['hermes_client'].hermes_callback=revoke
    with pytest.raises((AccessDenied,AuthenticationDenied)):begin(cases,case,holder,supervision)
    assert len(supervision['posts'])==1
    with owner_connection(tenant.db) as conn:
        assert conn.execute('SELECT count(*) AS n FROM gabriel_identity.specialist_agent_jobs WHERE organization_id=%s',(tenant.org,)).fetchone()['n']==0


def test_stopped_supervisor_blocks_manual_child_resume(tenant,cases,case,evidence,supervision):
    from gabriel.identity import specialist_agents as agents
    _,holder=intake(tenant,cases,case,evidence,'identity',dict(event='mfa_disabled',authorized='no'))
    result=begin(cases,case,holder,supervision)
    hermes.stop(cases,supervision['token'],result['run_id'])
    with connection(cases._dsn) as conn:
        p=cases._human(conn,supervision['token'])
        consent=conn.execute('SELECT revoked_at,revoked_by FROM gabriel_identity.ai_sharing_consents WHERE organization_id=%s AND run_id=%s',(p.organization_id,result['run_id'])).fetchone()
        assert consent['revoked_at'] is not None and consent['revoked_by']==p.user_id
        withdrawals=conn.execute("SELECT count(*) AS n FROM gabriel_identity.audit_events WHERE organization_id=%s AND event='hermes.ai_sharing_consent_withdrawn' AND target_id=%s",(p.organization_id,result['run_id'])).fetchone()['n']
        assert withdrawals==1
    with pytest.raises(AccessDenied,match='coordinator_not_active'):
        agents.resume(cases,supervision['vault'],supervision['token'],result['agents'][0]['result']['job_id'])
    assert len(supervision['posts'])==6


def test_unowned_selected_tab_cannot_be_substituted_for_a_fresh_read(tenant,cases,case,evidence,supervision):
    _,holder=intake(tenant,cases,case,evidence)
    with pytest.raises(AccessDenied,match='selected_tab_not_owned'):
        hermes.preflight(cases,supervision['vault'],supervision['token'],case['id'],holder['id'],lease_ids=[uuid4()])
    assert not supervision['posts']


@pytest.fixture(autouse=True)
def scoped_process_dsn(database,tmp_path,monkeypatch):
    path=tmp_path/'hermes-workbench.dsn'
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    with os.fdopen(fd,'w') as out:out.write(database.app)
    monkeypatch.setenv('GABRIEL_IDENTITY_DSN_FILE',str(path))


from testing.gabriel_identity.test_workbench_integration import boot,server,connect,call,csrf


@pytest.mark.parametrize('boot',['owner','analyst'],indirect=True)
def test_actual_https_supervisor_page_and_preflight_require_csrf_and_expose_blockers(tenant,cases,case,evidence,server):
    _,holder=intake(tenant,cases,case,evidence)
    cookie,_,_=connect(server)
    path='/cases/'+str(case['id'])+'/hermes'
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Chat with Gabriel' in html and 'Check chat readiness' in html and 'qualification pending' in html
    assert 'Live activity' in html and 'Your question for Gabriel' in html
    fields=dict(csrf=csrf(html),request_id=str(uuid4()),input_evidence_id=str(holder['id']),model=hermes.DEFAULT_MODEL,
        specialist_model=hermes.DEFAULT_MODEL,key_scope='personal',selected_leases='local',operation='preflight',question='What does this record establish?')
    code,html,response_headers=call(server,path,fields,cookie=cookie)
    assert code==200, f"preflight failed: {code} {response_headers.get('X-Gabriel-Test-Denial',response_headers.get('X-Gabriel-Test-Error','no diagnostic')+' '+response_headers.get('X-Gabriel-Test-Location',''))}"
    assert 'Investigation is blocked' in html and 'No inference was performed' in html
    assert 'Signed-in role:' in html and 'Investigation scope and expiry' in html
    assert 'Tab ID' in html and 'Read-only permission' in html and 'Expires' in html
    assert 'No live browser tab is selected' in html and 'Source coverage is partial; source authenticity is unverified.' in html
    assert 'read only browser scope' in html and 'case evidence only' in html and 'verified case source bytes' in html
    assert 'AI sharing consent has not been granted' in html and 'required before dispatch' in html
    assert 'Selected supervisor:' in html and 'via openrouter' in html and 'key source: personal' in html
    assert 'Budget and current usage' in html and 'Daily' in html and 'Monthly' in html and 'Per investigation' in html
    assert 'Estimated initial reservation' in html and 'maximum paid calls: 6' in html
    fields['csrf']='incorrect'
    assert call(server,path,fields,cookie=cookie)[0]==403
    code,html,headers=call(server,'/cases/'+str(case['id'])+'/gabriel/activity',cookie=cookie)
    assert code==200 and 'No Gabriel activity yet' in html
    assert 'http-equiv="refresh"' not in html
    assert 'id="live-updates" aria-pressed="false"' in html
    assert 'Live updates paused.' in html and 'Refresh activity' in html


def tab_sources(tenant,cases,case,supervision,*,count=2,visibility='visible_text_only',capture=True):
    from datetime import datetime,timezone
    from hashlib import sha256
    from gabriel.identity.browser_navigation import BrowserNavigationService
    from testing.gabriel_identity.test_specialist_analysis import document
    browser=BrowserNavigationService(tenant.db.app,cases.store)
    task=browser.create_browser_task(supervision['token'],'Generated Hermes selected tabs',900,20)
    facts=[];leases=[];contexts=[]
    for tab in range(count):
        scope=dict(browser='chrome',extension_version='0.4.0',installation_id=str(uuid4()),tab_id=tab+1,
            document_id=str(uuid4()),page_url='https://generated-console.invalid/security',account_label='Generated Hermes lab')
        lease=browser.issue_browser_lease(supervision['token'],task['id'],case['id'],scope,share_observations=True)
        browser.connect_browser(lease.token,scope)
        leases.append(lease);contexts.append(scope)
        if capture:
            text='Generated dashboard sign-in assertion '+str(tab+1)
            reply=browser.observe_browser(supervision['token'],lease.token,dict(schema_version=1,operation='browser.observe',
                request_id=str(uuid4()),sequence=1,context=scope,observed_at=datetime.now(timezone.utc).isoformat(),
                visibility=visibility,client_minimized=True,content=text))
            source=document('identity',dict(event='mfa_disabled',authorized='no'))
            fact=source['facts'][0];fact.update(evidence_id=str(reply['evidence_id']),evidence_digest=sha256(text.encode()).hexdigest())
            facts.append(fact)
    if not capture:return browser,leases,contexts,None
    source['case_id']=str(case['id']);source['as_of']=datetime.now(timezone.utc).isoformat().replace('+00:00','Z');source['facts']=facts
    holder=cases.acquire(tenant.token,case['id'],uuid4(),json.dumps(source),'Generated browser-bound typed facts',approved=True)
    return browser,leases,contexts,holder


def test_two_selected_tabs_require_real_current_captures_and_matching_typed_sources(tenant,cases,case,supervision):
    browser,leases,contexts,holder=tab_sources(tenant,cases,case,supervision)
    ids=[str(l.id) for l in leases]
    result=hermes.preflight(cases,supervision['vault'],supervision['token'],case['id'],holder['id'],lease_ids=ids)
    assert result['ready'] and result['selected_leases']==ids and result['scope']=='selected_tabs_and_bound_typed_facts'
    assert result['identity_role'] in {'owner','admin','analyst'} and result['case_id']==str(case['id']) and result['case_state']=='open'
    assert result['coverage']=='partial' and result['source_authenticity']=='unverified'
    assert result['ai_export_consent']=='required_before_dispatch' and result['model_calls']==0
    assert result['spending']['estimated_reservation_microusd']==6304 and result['spending']['concurrent_slots_limit']==2
    assert result['spending']['daily_limit_microusd']>0 and result['spending']['monthly_limit_microusd']>0
    assert result['selected_models']==dict(supervisor_model=hermes.DEFAULT_MODEL,supervisor_provider='openrouter',
        specialist_model=hermes.DEFAULT_MODEL,specialist_provider='openrouter',key_scope='personal')
    assert [tab['lease_id'] for tab in result['selected_tabs']]==ids
    assert all(tab['case_id']==str(case['id']) and type(tab['tab_id']) is int
        and tab['read_only_operations']==['browser.observe'] and tab['expires_at']
        for tab in result['selected_tabs'])
    checks={item['check']:item['status'] for item in result['checks']}
    assert checks['read_only_browser_scope']=='browser_observe_only' and checks['separate_ai_sharing_consent']=='required_before_dispatch'
    assert checks['selected_tab_expiry_rechecked']=='current' and checks['partial_source_coverage_and_unverified_source_truth']=='partial_unverified'
    assert not supervision['posts']
    browser.revoke_browser_lease(supervision['token'],leases[1].id)
    with pytest.raises(AccessDenied,match='selected_tab_not_current'):
        hermes.preflight(cases,supervision['vault'],supervision['token'],case['id'],holder['id'],lease_ids=ids)


@pytest.mark.parametrize('visibility',['partial','missing'])
def test_heartbeat_or_partial_capture_never_passes_tab_preflight(tenant,cases,case,evidence,supervision,visibility):
    _,fallback=intake(tenant,cases,case,evidence)
    browser,leases,contexts,holder=tab_sources(tenant,cases,case,supervision,count=1,visibility='partial',capture=visibility!='missing')
    with pytest.raises(AccessDenied,match='fresh_tab_read_required|fresh_dashboard_facts_required'):
        hermes.preflight(cases,supervision['vault'],supervision['token'],case['id'],(holder or fallback)['id'],lease_ids=[str(leases[0].id)])
    assert not supervision['posts']


def test_partial_tabs_freeze_receipts_and_require_exact_selected_sources(tenant,cases,case,supervision):
    from gabriel.identity import browser_hermes

    token=supervision['token']
    _,leases,_,_=tab_sources(tenant,cases,case,supervision,visibility='partial')
    ids=[str(lease.id) for lease in leases]
    prepared=browser_hermes.prepare(cases,token,case['id'],ids)
    assert prepared==browser_hermes.prepare(cases,token,case['id'],list(reversed(ids)))
    assert not prepared['visible_text_exported'] and prepared['model_calls']==0
    document=json.loads(cases.read_evidence(token,prepared['facts_evidence_id']).reveal())
    assert [fact['type'] for fact in document['facts']]==['artifact','coverage']*2
    assert {fact['data']['state'] for fact in document['facts'] if fact['type']=='coverage'}=={'missing'}
    assert 'Generated dashboard' not in json.dumps(document)
    result=hermes.preflight(cases,supervision['vault'],token,case['id'],prepared['facts_evidence_id'],lease_ids=ids)
    assert result['ready'] and result['selected_leases']==ids
    for subset in ([],ids[:1]):
        with pytest.raises(AccessDenied,match='selected_tabs_required|must_bind_current_tab_read'):
            hermes.preflight(cases,supervision['vault'],token,case['id'],prepared['facts_evidence_id'],lease_ids=subset)
    assert not supervision['posts']


def test_changed_tab_during_hermes_provider_call_stops_before_child_dispatch(tenant,cases,case,supervision):
    from datetime import datetime,timezone
    from gabriel.identity import browser_hermes

    token=supervision['token']
    browser,leases,contexts,_=tab_sources(tenant,cases,case,supervision,count=1,visibility='partial')
    ids=[str(leases[0].id)]
    prepared=browser_hermes.prepare(cases,token,case['id'],ids)
    supervision['hermes_client'].selected=['telemetry_health']

    def change_capture():
        browser.heartbeat_browser(leases[0].token,contexts[0])
        browser.observe_browser(token,leases[0].token,dict(schema_version=1,operation='browser.observe',
            request_id=str(uuid4()),sequence=2,context=contexts[0],observed_at=datetime.now(timezone.utc).isoformat(),
            visibility='partial',client_minimized=True,content='Generated dashboard after capture change.'))

    supervision['hermes_client'].hermes_callback=change_capture
    with pytest.raises(AccessDenied,match='must_bind_current_tab_read'):
        hermes.start(cases,supervision['vault'],token,case['id'],uuid4(),prepared['facts_evidence_id'],
            approved=True,lease_ids=ids)
    assert len(supervision['posts'])==1
    packet=json.loads(supervision['posts'][0]['messages'][1]['content'])
    assert {row['type'] for row in packet['observations']}=={'artifact','coverage'}
    assert 'Generated dashboard sign-in assertion 1' not in json.dumps(packet)
    assert 'Generated dashboard after capture change.' not in json.dumps(packet)
    with owner_connection(tenant.db) as conn:
        assert conn.execute('SELECT count(*) AS n FROM gabriel_identity.specialist_agent_jobs WHERE organization_id=%s',
            (tenant.org,)).fetchone()['n']==0


def test_completed_navigation_requires_new_capture_before_receipt_freeze(tenant,cases,case,supervision):
    from gabriel.identity import browser_hermes
    from gabriel.identity.browser_navigation import OPERATOR_PAGES

    token=supervision['token']
    browser,leases,contexts,_=tab_sources(tenant,cases,case,supervision,count=1,visibility='partial')
    lease,context=leases[0],contexts[0]
    destination='https://generated-console.invalid/alerts'
    browser.grant_navigation(token,lease.token,uuid4(),OPERATOR_PAGES,[destination])
    intent=browser.prepare_navigation(token,lease.token,uuid4(),destination)
    with pytest.raises(AccessDenied,match='navigation_outcome_unresolved'):
        browser_hermes.prepare(cases,token,case['id'],[lease.id])
    browser.complete_navigation(token,lease.token,intent['id'],dict(context,page_url=destination,document_id=str(uuid4())))
    with pytest.raises(AccessDenied,match='post_navigation_capture_required'):
        browser_hermes.prepare(cases,token,case['id'],[lease.id])


def test_workbench_prepares_selected_receipts_before_model_consent(tenant,cases,case,server):
    _,leases,_,_=tab_sources(tenant,cases,case,dict(token=tenant.token),visibility='partial')
    cookie,_,_=connect(server)
    path='/cases/'+str(case['id'])+'/gabriel'
    status,html,_=call(server,path,cookie=cookie)
    assert status==200 and 'Prepare selected tab evidence' in html
    fields=[('csrf',csrf(html)),('operation','prepare_tabs')]
    fields.extend(('selected_leases',str(lease.id)) for lease in leases)
    status,html,_=call(server,path,fields,cookie=cookie)
    assert status==200 and 'Selected tab receipts prepared. No model call was made.' in html
    assert 'Review the frozen capture integrity and visibility evidence' in html
    assert all('value="'+str(lease.id)+'" selected' in html for lease in leases)
    assert 'Generated dashboard sign-in assertion' not in html
