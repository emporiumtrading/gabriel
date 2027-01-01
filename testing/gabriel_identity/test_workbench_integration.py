"""Actual HTTPS workbench forms, live identity, PostgreSQL and encrypted evidence."""
from concurrent.futures import ThreadPoolExecutor
import base64
import http.client
import json
import os
import re
import secrets
import socket
import ssl
import subprocess
import sys
import time
from urllib.parse import urlencode
from uuid import uuid4

import pytest

from gabriel.identity.checkpoints import read_document,write_document
from gabriel.identity.service import provision_organization
from gabriel.identity.workbench import COOKIE,load_workbench,prepare_workbench,recovery_guidance
from gabriel.identity.model_budget import ModelBudgetService
from testing.gabriel_identity.test_identity_integration import tenant,owner_connection
from testing.gabriel_identity.test_browser_monitoring_integration import database
from testing.gabriel_identity.test_cases_integration import cases,case,evidence,CONTENT,audit_permission
from testing.gabriel_identity.test_retention_integration import aged,retention
from testing.gabriel_identity.tls_lab import certificates
from testing.gabriel_identity.test_browser_sessions_integration import context
from testing.gabriel_identity.test_browser_observations_integration import payload

pytestmark=pytest.mark.integration


# Current extension leases cannot exist in the historical schemas exercised
# by other suites. Keep the CLI and HTTPS subprocesses on our module's database.
@pytest.fixture(autouse=True)
def workbench_process_dsn(database,tmp_path,monkeypatch):
    path=tmp_path/'workbench-test.dsn'
    with os.fdopen(os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600),'w') as stream:
        stream.write(database.app)
    monkeypatch.setenv('GABRIEL_IDENTITY_DSN_FILE',str(path))


@pytest.fixture
def boot(tenant,cases,tmp_path,monkeypatch,request):
    with socket.socket() as sock:
        sock.bind(('127.0.0.1',0)); port=sock.getsockname()[1]
    directory=tmp_path/'workbench'
    target='https://localhost:'+str(port)
    token=tenant.token
    if getattr(request,'param','owner') in {'viewer','analyst','admin'}:
        password=secrets.token_urlsafe(24)
        cases.create_member(token,'workbench-viewer',password,getattr(request,'param'))
        token=cases.login(tenant.org,'workbench-viewer',password).token
    prepare_workbench(cases,token,target,directory)
    keys=tmp_path/'keys.json'
    ring=cases.store.keys
    write_document(keys,dict(schema_version=1,purpose='evidence-v1',generation=ring.generation,active=ring.active,
        keys={k:base64.b64encode(v).decode() for k,v in ring._keys.items()}))
    monkeypatch.setenv('GABRIEL_EVIDENCE_KEYRING_FILE',str(keys))
    monkeypatch.setenv('GABRIEL_EVIDENCE_ROOT',str(cases.store.root))
    from testing.gabriel_identity.test_vault_integration import fresh_ring
    provider_ring=fresh_ring()
    provider_keys=tmp_path/'provider-keyring.json'
    write_document(provider_keys,dict(schema_version=1,generation=provider_ring.generation,active=provider_ring.active,
        keys={k:base64.b64encode(v).decode() for k,v in provider_ring._keys.items()}))
    monkeypatch.setenv('GABRIEL_PROVIDER_KEYRING_FILE',str(provider_keys))
    monkeypatch.setenv('GABRIEL_WORKBENCH_TEST_DIAGNOSTICS','1')
    monkeypatch.setenv('GABRIEL_WORKBENCH_TEST_DIAGNOSTICS','1')
    return dict(directory=directory,port=port,target=target,ticket=read_document(directory/'claim.json',private=True)['ticket'],tls=certificates(tmp_path))


def capture_generated_page(body):
    if os.environ.get('GABRIEL_GENERATED_PAGE_AUDIT') == '1':
        # Isolated fixture mount only. Never include the private snapshots in CI artifacts.
        from pathlib import Path
        inert = re.sub(r'<script[^>]*>.*?</script>', '', body, flags=re.S)
        inert = re.sub(r'(<input[^>]*type="hidden"[^>]*value=")[^"]*', r'\1', inert)
        destination = Path('/generated-pages') / (uuid4().hex + '.html')
        with destination.open('x', encoding='utf-8') as stream:
            stream.write(inert)


def call(boot,path,fields=None,*,cookie=None,origin=None,headers=None,method=None,raw=None,trust=True,timeout=8):
    context=ssl.create_default_context(cafile=str(boot['tls']['ca.pem'])) if trust else ssl.create_default_context()
    client=http.client.HTTPSConnection('localhost',boot['port'],context=context,timeout=timeout)
    method=method or ('POST' if fields is not None else 'GET')
    request_headers=dict(headers or {})
    if fields is not None:
        request_headers.setdefault('Content-Type','application/x-www-form-urlencoded')
        request_headers.setdefault('Origin',origin or boot['target'])
    if cookie: request_headers['Cookie']=cookie
    try:
        client.request(method,path,body=raw if raw is not None else urlencode(fields) if fields is not None else None,headers=request_headers)
        response=client.getresponse()
        body = response.read().decode()
        # Apply the shared shell checks to every rendered route exercised by this suite,
        # including permission, recovery, detail and interrupted-operation screens.
        if body and response.getheader('Content-Type', '').startswith('text/html'):
            assert '<html lang="en">' in body and '<title>' in body
            assert body.count('<main ') == body.count('<h1>') == 1
            assert '<main id="main" tabindex="-1">' in body and 'href="#main"' in body
            assert not re.search(r'tabindex="[1-9]', body)
            capture_generated_page(body)
        return response.status,body,dict(response.getheaders())
    finally: client.close()


@pytest.fixture
def server(boot):
    process=subprocess.Popen([sys.executable,'-m','gabriel.identity.workbench_cli','serve','--configuration',str(boot['directory']/'workbench.json'),
        '--certificate',str(boot['tls']['server.pem']),'--key',str(boot['tls']['server.key']),'--bind','127.0.0.1:'+str(boot['port'])],
        stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True)
    try:
        end=time.monotonic()+12
        while time.monotonic()<end:
            if process.poll() is not None: raise AssertionError('workbench exited before readiness')
            try:
                if call(boot,'/claim')[0]==200: break
            except OSError: pass
            time.sleep(0.05)
        else: raise AssertionError('workbench TLS readiness failed')
        yield boot
    finally:
        process.terminate()
        out,err=process.communicate(timeout=10)
        assert boot['ticket'] not in out+err and CONTENT not in out+err


def csrf(html): return re.search(r'name="csrf" value="([A-Za-z0-9_-]+)"',html)[1]


def connect(server):
    code,html,_=call(server,'/claim')
    assert code==200
    token=csrf(html)
    code,_,headers=call(server,'/claim',dict(csrf=token,ticket=server['ticket']))
    assert code==303
    return headers['Set-Cookie'].split(';',1)[0],token,headers


def test_local_team_sessions_are_independent(tenant,cases,server):
    owner_cookie,_,_=connect(server)
    password=secrets.token_urlsafe(24)
    cases.create_member(tenant.token,'parallel-workbench-analyst',password,'analyst')
    code,html,_=call(server,'/login')
    assert code==200 and 'Each sign-in has its own session' in html
    code,_,headers=call(server,'/login',dict(csrf=csrf(html),organization_id=str(tenant.org),
        username='parallel-workbench-analyst',password=password))
    assert code==303 and headers['Location']=='/cases'
    analyst_cookie=headers['Set-Cookie'].split(';',1)[0]
    assert analyst_cookie.startswith(COOKIE+'=gb1_') and analyst_cookie!=owner_cookie
    assert call(server,'/cases',cookie=owner_cookie)[0]==200
    code,analyst_page,_=call(server,'/cases',cookie=analyst_cookie)
    assert code==200 and csrf(analyst_page)!=csrf(call(server,'/cases',cookie=owner_cookie)[1])
    assert call(server,'/members',cookie=analyst_cookie)[0]==403
    code,_,headers=call(server,'/disconnect',{'csrf':csrf(analyst_page)},cookie=analyst_cookie)
    assert code==200 and 'Max-Age=0' in headers['Set-Cookie']
    assert call(server,'/cases',cookie=analyst_cookie)[0]==403
    assert call(server,'/cases',cookie=owner_cookie)[0]==200


def test_workbench_member_revocation_ends_its_individual_session(tenant,cases,server):
    connect(server)
    password=secrets.token_urlsafe(24)
    member=cases.create_member(tenant.token,'revoked-workbench-analyst',password,'analyst')
    code,html,_=call(server,'/login')
    assert code==200
    code,_,headers=call(server,'/login',dict(csrf=csrf(html),organization_id=str(tenant.org),
        username='revoked-workbench-analyst',password=password))
    assert code==303
    analyst_cookie=headers['Set-Cookie'].split(';',1)[0]
    assert call(server,'/cases',cookie=analyst_cookie)[0]==200
    cases.set_membership(tenant.token,member,'analyst',False)
    assert call(server,'/cases',cookie=analyst_cookie)[0]==403


def test_owner_password_reset_revokes_only_the_target_member_session(tenant,cases,server):
    owner_cookie,_,_=connect(server)
    old_password=secrets.token_urlsafe(24)
    new_password=secrets.token_urlsafe(24)
    member=cases.create_member(tenant.token,'password-reset-workbench-user',old_password,'analyst')
    code,login_page,_=call(server,'/login')
    assert code==200
    code,_,headers=call(server,'/login',dict(csrf=csrf(login_page),organization_id=str(tenant.org),
        username='password-reset-workbench-user',password=old_password))
    assert code==303
    old_cookie=headers['Set-Cookie'].split(';',1)[0]
    _,owner_page,_=call(server,'/members',cookie=owner_cookie)
    code,_,headers=call(server,'/members/'+str(member)+'/password',dict(csrf=csrf(owner_page),password=new_password,
        confirm_password=new_password,confirm='yes'),cookie=owner_cookie)
    assert code==303 and headers['Location']=='/members'
    assert call(server,'/cases',cookie=old_cookie)[0]==403
    code,login_page,_=call(server,'/login')
    assert code==200
    code,_,headers=call(server,'/login',dict(csrf=csrf(login_page),organization_id=str(tenant.org),
        username='password-reset-workbench-user',password=new_password))
    assert code==303
    assert call(server,'/cases',cookie=headers['Set-Cookie'].split(';',1)[0])[0]==200
    assert call(server,'/cases',cookie=owner_cookie)[0]==200


def test_customer_provider_screen_stores_nvidia_privately_and_requires_csrf(tenant,server):
    cookie,token,_=connect(server)
    code,html,_=call(server,'/providers',cookie=cookie)
    assert code==200 and 'Your AI keys' in html and '$18 account credit' in html
    assert all(text in html for text in ('Not added','No route configured','availability not checked here','No production configuration admitted'))
    member_code,member_html,_=call(server,'/members',cookie=cookie)
    assert member_code==200 and 'minlength="16"' in member_html
    assert 'type="password" name="api_key"' in html and 'no shared API key' in html
    value='generated-workbench-key-'+secrets.token_urlsafe(32)
    fields=dict(csrf='wrong',provider='nvidia',api_key=value)
    assert call(server,'/providers/save',fields,cookie=cookie)[0]==403
    fields['csrf']=token
    code,body,headers=call(server,'/providers/save',fields,cookie=cookie)
    assert code==303 and headers['Location']=='/providers' and value not in body+repr(headers)
    code,html,_=call(server,'/providers',cookie=cookie)
    assert code==200 and 'Validation pending' in html and value not in html
    assert re.search(r'<tr><td>NVIDIA</td><td>Saved</td><td>Validation pending</td><td>No route configured</td><td>Unavailable</td>',html)
    with owner_connection(tenant.db) as conn:
        row=conn.execute("SELECT * FROM gabriel_identity.provider_secrets WHERE organization_id=%s AND provider='nvidia'",(tenant.org,)).fetchone()
    assert row and value.encode() not in bytes(row['ciphertext'])
    assert call(server,'/providers/revoke',dict(csrf=token,provider='nvidia'),cookie=cookie)[0]==303
    code,html,_=call(server,'/providers',cookie=cookie)
    assert code==200 and value not in html
    assert '<td>NVIDIA</td><td>Removed</td><td>Revoked; not usable</td>' in html


def test_mcp_connection_screen_registers_generated_connection(tenant,server):
    cookie,token,_=connect(server)
    code,html,_=call(server,'/mcp',cookie=cookie)
    assert code==200 and 'No MCP connections yet' in html
    bearer='generated-workbench-mcp-'+secrets.token_urlsafe(32)
    fields=dict(csrf='wrong',name='generated_mcp',endpoint='https://mcp.example.test/mcp',
        roles='alert_triage, malware_memory_exploit',bearer_token=bearer)
    assert call(server,'/mcp/register',fields,cookie=cookie)[0]==403
    fields['csrf']=token
    code,body,headers=call(server,'/mcp/register',fields,cookie=cookie)
    assert code==303 and headers['Location']=='/mcp' and bearer not in body+repr(headers)
    code,html,_=call(server,'/mcp',cookie=cookie)
    assert code==200 and 'generated_mcp' in html and 'alert_triage' in html and 'malware_memory_exploit' in html
    assert 'https://mcp.example.test/mcp' in html and bearer not in html


def test_mcp_fixed_read_template_screen_creates_and_revokes_exact_binding(tenant,server):
    cookie,token,_=connect(server)
    fields=dict(csrf=token,name='generated_mcp_templates',endpoint='https://mcp.example.test/mcp',
        roles='alert_triage',bearer_token='')
    assert call(server,'/mcp/register',fields,cookie=cookie)[0]==303
    with owner_connection(tenant.db) as conn:
        row=conn.execute("SELECT id FROM gabriel_identity.mcp_connections WHERE organization_id=%s AND name='generated_mcp_templates'",(tenant.org,)).fetchone()
        manifest=json.dumps([{'name':'search_alerts','description':'Read alerts','annotations':{'readOnlyHint':True,'destructiveHint':False},'inputSchema':{'type':'object','properties':{'limit':{'type':'integer','minimum':1},'window':{'type':'string','maxLength':64}},'additionalProperties':False}}])
        conn.execute("""UPDATE gabriel_identity.mcp_connections SET tool_manifest=%s,tool_manifest_digest=%s,
            status='ready',checked_at=clock_timestamp() WHERE organization_id=%s AND id=%s""",
            (manifest,'f'*64,tenant.org,row['id']))
    code,html,_=call(server,'/mcp',cookie=cookie)
    assert code==200 and 'Approve fixed read for generated_mcp_templates' in html and 'search_alerts' in html
    assert 'Review admitted input/output schema bounds before approval' in html and '&quot;maxLength&quot;:64' in html
    create=dict(csrf=token,connection_id=str(row['id']),name='alert_context',tool='search_alerts',
        arguments='{"limit":1,"window":"generated"}',confirm='yes')
    assert call(server,'/mcp/template/create',dict(create,confirm='no'),cookie=cookie)[0]==403
    assert call(server,'/mcp/template/create',dict(create,arguments='{"token":"abc"}'),cookie=cookie)[0]==403
    assert call(server,'/mcp/template/create',create,cookie=cookie)[0]==303
    with owner_connection(tenant.db) as conn:
        template=conn.execute('SELECT * FROM gabriel_identity.mcp_read_templates WHERE organization_id=%s',(tenant.org,)).fetchone()
    assert template['tool']=='search_alerts' and template['revoked_at'] is None
    code,html,_=call(server,'/mcp',cookie=cookie)
    assert code==200 and 'Approved fixed reads' in html and 'alert_context' in html and template['argument_digest'] in html
    revoke_path='/mcp/template/'+str(template['id'])+'/revoke'
    revoke=dict(csrf=token,digest=template['argument_digest'],confirm='yes')
    assert call(server,revoke_path,dict(revoke,confirm='no'),cookie=cookie)[0]==403
    assert call(server,revoke_path,dict(revoke,digest='0'*64),cookie=cookie)[0]==403
    assert call(server,revoke_path,revoke,cookie=cookie)[0]==303
    code,html,_=call(server,'/mcp',cookie=cookie)
    assert code==200 and 'Revoked' in html and 'Revoke fixed read alert_context' not in html


def test_thirteen_role_selector_persists_typed_review_and_shows_uncertainty(tenant,cases,case,evidence,server):
    from testing.gabriel_identity.test_specialist_analysis_integration import intake
    _,holder=intake(tenant,cases,case,evidence)
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/specialists'
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Specialist assessments' in html
    from gabriel.identity.specialist_contracts import ROLES
    assert len(ROLES)==13
    assert all('value="'+role+'"' in html for role in ROLES)
    plan_code,plan_html,_=call(server,'/cases/'+str(case['id'])+'/coordinator',cookie=cookie)
    assert plan_code==200 and 'Thirteen-specialist plans review rules' in plan_html
    assert 'Create thirteen-specialist plan' in plan_html
    fields=dict(csrf=token,request_id=str(uuid4()),role='alert_triage',input_evidence_id=str(holder['id']))
    code,_,headers=call(server,path,fields,cookie=cookie)
    assert code==303
    code,html,_=call(server,headers['Location'],cookie=cookie)
    assert code==200 and 'urgent review' in html and 'Attacker status: unknown' in html
    assert 'Hypotheses for review' in html and 'Alternative explanation' in html and 'Uncertainty' in html
    runs=cases.list_specialist_runs(tenant.token,case['id'])['runs']
    assert len(runs)==1 and runs[0]['role']=='alert_triage'


def test_attack_review_form_persists_hypothesis_and_source_links(tenant,cases,case,evidence,server):
    from testing.gabriel_identity.test_attack_pattern_runs_integration import intake,event_document
    generated=dict(event_document(case['id'],evidence),missing_sources=[])
    document,holder=intake(tenant,cases,case,evidence,generated,plans=('all-local-patterns',))
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/attack-reviews'
    assert 'Attack pattern review' in call(server,'/cases/'+str(case['id']),cookie=cookie)[1]
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Run bounded local hunt' in html and '0 console queries, 0 model calls' in html
    fields=dict(csrf=token,request_id=str(uuid4()),input_evidence_id=str(holder['id']),playbook_id='all-local-patterns')
    assert call(server,path,dict(fields,csrf='generated-wrong-csrf'),cookie=cookie)[0]==403
    assert not cases.list_attack_reviews(tenant.token,case['id'])['runs']
    code,_,headers=call(server,path,fields,cookie=cookie)
    assert code==303
    code,html,_=call(server,headers['Location'],cookie=cookie)
    assert code==200 and 'Candidate patterns need urgent review' in html and 'brute force' in html
    assert 'Suspected; needs review' in html and 'Alternative explanation' in html and 'Missing source coverage' in html
    assert 'All local event patterns' in html and 'version 1.1.0' in html
    assert '/evidence/'+str(evidence['id']) in html and 'Model cost $0' in html
    assert document['events'][0]['actor_id'] not in html and tenant.token not in html
    search=headers['Location']+'/events'
    assert search in html
    query={'csrf':token,'event_type':'auth_failure','from':'','to':'','limit':'5'}
    code,filtered,_=call(server,search,query,cookie=cookie)
    assert code==200 and 'Distinct events matched · 10 · Omitted by limit · 5' in filtered
    assert filtered.count('Inspect receipt</a>')==5 and 'No external query was sent' in filtered
    assert document['events'][0]['actor_id'] not in filtered and document['events'][0]['event_id'] not in filtered
    window=dict(query,**{'from':'2026-10-20T12:09:00Z','to':'2026-10-20T12:09:02Z'})
    assert 'Distinct events matched · 2' in call(server,search,window,cookie=cookie)[1]
    assert call(server,search,dict(query,event_type='invalid'),cookie=cookie)[0]==403
    assert call(server,search,dict(query,program='unsupported'),cookie=cookie)[0]==403
    assert call(server,search,dict(window,to='2026-11-20T12:09:02Z'),cookie=cookie)[0]==403
    assert len(cases.list_attack_reviews(tenant.token,case['id'])['runs'])==1


@pytest.mark.parametrize('boot',['viewer'],indirect=True)
def test_provider_forms_are_hidden_and_denied_for_viewer(server):
    cookie,token,_=connect(server)
    assert 'Your AI keys' not in call(server,'/cases',cookie=cookie)[1]
    assert call(server,'/providers',cookie=cookie)[0]==403
    assert call(server,'/providers/save',dict(csrf=token,provider='nvidia',api_key='generated-key'),cookie=cookie)[0]==403


def test_spending_screen_changes_real_limits_and_pauses_reservations(tenant,server):
    cookie,token,_=connect(server)
    code,html,_=call(server,'/spending',cookie=cookie)
    assert code==200 and 'AI spending' in html and '$18.000000' in html and 'Models are not active' in html
    assert tenant.token not in html and server['ticket'] not in html
    fields=dict(csrf=token,month='17.50',day='0.25',investigation='0.025',enabled='no')
    code,_,headers=call(server,'/spending/limits',fields,cookie=cookie)
    assert code==303 and headers['Location']=='/spending'
    limits=ModelBudgetService(tenant.db.app).status(tenant.token)['limits']
    assert limits==dict(enabled=False,month_microusd=17500000,day_microusd=250000,investigation_microusd=25000)
    assert 'New reservations paused' in call(server,'/spending',cookie=cookie)[1]


def test_environment_profile_requires_explicit_content_view_and_separates_assessments(tenant,cases,case,evidence,server):
    from testing.gabriel_identity.test_attack_pattern_runs_integration import intake
    document,holder=intake(tenant,cases,case,evidence)
    cases.run_attack_review(tenant.token,case['id'],uuid4(),holder['id'],playbook_id='authentication-risk')
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/environment'
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Security-control effectiveness: Not validated' in html and 'Compliance coverage: Not assessed' in html
    assert 'Age at last read' in html and 'Freshness assessment: Not assessed' in html
    assert document['events'][0]['actor_id'] not in html and 'View reported asset and identity keys' in html
    assert call(server,path+'/content',cookie=cookie)[0]==403
    assert call(server,path+'/content',dict(csrf='generated-invalid'),cookie=cookie)[0]==403
    code,html,_=call(server,path+'/content',dict(csrf=token),cookie=cookie)
    assert code==200 and document['events'][0]['actor_id'] in html
    assert 'Reported event paths' in html and str(evidence['id']) in html
    assert 'Source records and assessments' in html and 'unknown' in html and 'unverified' in html
    assert 'Save assessment for source '+str(evidence['id']) in html
    fields=dict(csrf=token,evidence_id=str(evidence['id']),owner='Generated SOC team',coverage='partial',
        correction_reason='Initial generated source review',
        authority='limited',freshness='stale',effectiveness='partial',
        discrepancy_review='Compare against the secondary collector',
        recovery_dependencies='Restore the collector from the approved backup')
    assert call(server,path+'/assess',dict(fields,csrf='generated-invalid'),cookie=cookie)[0]==403
    code,_,headers=call(server,path+'/assess',fields,cookie=cookie)
    assert code==303 and headers['Location']==path+'/content'
    code,html,_=call(server,headers['Location'],dict(csrf=token),cookie=cookie)
    assert code==200 and 'Generated SOC team' in html and 'owner_reported_unverified' in html
    assert 'Compare against the secondary collector' in html and 'Restore the collector from the approved backup' in html


def test_thirteen_specialist_plan_form_runs_all_roles_and_replay_is_stable(tenant,cases,case,evidence,server):
    from testing.gabriel_identity.test_specialist_analysis_integration import intake
    _,typed=intake(tenant,cases,case,evidence)
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/coordinator'
    assert 'Create thirteen-specialist plan' in call(server,path,cookie=cookie)[1]
    code,_,headers=call(server,path+'/new',dict(csrf=token,request_id=str(uuid4()),input_evidence_id=str(typed['id'])),cookie=cookie)
    assert code==303
    detail=headers['Location'];run_id=detail.rsplit('/',1)[1]
    assert call(server,detail+'/run',dict(csrf='generated-invalid'),cookie=cookie)[0]==403
    assert cases.get_coordinator(tenant.token,run_id)['completed_steps']==0
    # This endpoint persists all twelve reviews before replying; ordinary HTTPS calls keep the shorter deadline.
    assert call(server,detail+'/run',dict(csrf=token),cookie=cookie,timeout=30)[0]==303
    html=call(server,detail,cookie=cookie)[1]
    assert '13 of 13 local steps complete' in html and 'Review specialist assessment' in html
    assert 'Run remaining specialist reviews' not in html and 'confidence is unqualified' in html
    assert len(cases.list_specialist_runs(tenant.token,case['id'])['runs'])==13
    assert call(server,detail+'/run',dict(csrf=token),cookie=cookie)[0]==303
    assert len(cases.list_specialist_runs(tenant.token,case['id'])['runs'])==13


def test_local_plan_forms_persist_steps_replay_receipts_and_stop(tenant,cases,case,evidence,server):
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/coordinator'
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Create local plan' in html and 'does not assess an attack' in html
    request=str(uuid4())
    code,_,headers=call(server,path+'/new',dict(csrf=token,request_id=request),cookie=cookie)
    assert code==303
    detail=headers['Location']
    run_id=detail.rsplit('/',1)[1]
    code,_,again=call(server,path+'/new',dict(csrf=token,request_id=request),cookie=cookie)
    assert code==303 and again['Location']==detail
    assert len(cases.list_coordinator_runs(tenant.token,case['id'])['runs'])==1
    assert cases.get_coordinator(tenant.token,run_id)['completed_steps']==0
    for _ in range(2):
        assert call(server,detail+'/next',dict(csrf=token,sequence='1'),cookie=cookie)[0]==303
    state=cases.get_coordinator(tenant.token,run_id)
    assert state['completed_steps']==1 and state['steps'][1]['claimed_at'] is None
    html=call(server,detail,cookie=cookie)[1]
    assert 'Receipt checksum' in html and str(evidence['id']) in html and CONTENT not in html
    assert call(server,detail+'/next',dict(csrf=token,sequence='2'),cookie=cookie)[0]==303
    html=call(server,detail,cookie=cookie)[1]
    assert 'Local checks complete' in html and 'Review telemetry assessment' in html and 'Run next local step' not in html
    assert call(server,detail+'/stop',dict(csrf=token),cookie=cookie)[0]==303
    assert cases.get_coordinator(tenant.token,run_id)['status']=='stopped'
    assert 'Stop this plan' not in call(server,detail,cookie=cookie)[1]
    assert call(server,detail+'/next',dict(csrf=token,sequence='2'),cookie=cookie)[0]==403


@pytest.mark.parametrize('attack',['no_cookie','csrf','origin','extra','sequence','get'])
def test_local_plan_actions_reject_invalid_boundary_without_claim(tenant,cases,case,server,attack):
    run=cases.begin_coordinator(tenant.token,case['id'],uuid4())
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/coordinator/'+run['id']+'/next'
    fields=dict(csrf=token,sequence='1')
    kwargs=dict(cookie=cookie)
    if attack=='no_cookie': kwargs={}
    elif attack=='csrf': fields['csrf']='wrong'
    elif attack=='origin': kwargs['origin']='https://unapproved.invalid'
    elif attack=='extra': fields['operation']='external_action'
    elif attack=='sequence': fields['sequence']='3'
    elif attack=='get': fields=None
    assert call(server,path,fields,**kwargs)[0]==403
    assert cases.get_coordinator(tenant.token,run['id'])['steps'][0]['claimed_at'] is None


def test_local_plan_wrong_case_and_foreign_tenant_cannot_mutate(tenant,cases,case,server):
    run=cases.begin_coordinator(tenant.token,case['id'],uuid4())
    other=cases.create_case(tenant.token,'Generated wrong path case')
    password=secrets.token_urlsafe(24)
    org,_=provision_organization(tenant.db.owner,'Generated foreign plan','owner',password)
    foreign=cases.login(org,'owner',password).token
    foreign_case=cases.create_case(foreign,'Generated foreign plan case')
    foreign_run=cases.begin_coordinator(foreign,foreign_case['id'],uuid4())
    cookie,token,_=connect(server)
    for case_id,run_id in [(str(other['id']),run['id']),(str(case['id']),foreign_run['id'])]:
        path='/cases/'+case_id+'/coordinator/'+run_id
        assert call(server,path,cookie=cookie)[0]==403
        assert call(server,path+'/stop',dict(csrf=token),cookie=cookie)[0]==403
    assert cases.get_coordinator(tenant.token,run['id'])['status']=='pending_local_steps'
    assert cases.get_coordinator(foreign,foreign_run['id'])['status']=='pending_local_steps'


@pytest.mark.parametrize('boot',['viewer'],indirect=True)
def test_viewer_plan_history_has_no_controls_and_cannot_mutate(tenant,cases,case,server):
    run=cases.begin_coordinator(tenant.token,case['id'],uuid4())
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/coordinator'
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and run['id'] in html and 'Create local plan' not in html
    detail=path+'/'+run['id']
    html=call(server,detail,cookie=cookie)[1]
    assert 'Run next local step' not in html and 'Stop this plan' not in html
    assert call(server,path+'/new',dict(csrf=token,request_id=str(uuid4())),cookie=cookie)[0]==403
    assert call(server,detail+'/next',dict(csrf=token,sequence='1'),cookie=cookie)[0]==403
    assert call(server,detail+'/stop',dict(csrf=token),cookie=cookie)[0]==403
    assert cases.get_coordinator(tenant.token,run['id'])['completed_steps']==0


def test_case_request_denial_includes_contextual_recovery_guidance(tenant,cases,case,server):
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/hermes'
    code,html,_=call(server,path,dict(csrf=token),cookie=cookie)
    assert code==403
    assert 'Open this case’s Live activity' in html
    assert 'do not retry' in html
    assert '/cases/'+str(case['id'])+'/gabriel/activity' in html


@pytest.mark.parametrize(('path','title','detail','link'),[
    ('/cases/00000000-0000-0000-0000-000000000001/coordinator/00000000-0000-0000-0000-000000000002/next',
     'Check the saved investigation plan','create a new plan','/coordinator'),
    ('/cases/00000000-0000-0000-0000-000000000001/agents/00000000-0000-0000-0000-000000000002/stop',
     'Check the saved specialist run','do not retry until you have checked them','/gabriel/activity'),
    ('/cases/00000000-0000-0000-0000-000000000001/tools',
     'Check the saved tool report','do not call a model or a security console','/agents'),
    ('/cases/00000000-0000-0000-0000-000000000001/memory/forget',
     'Review memory and its audit record','inspect the audit record','/memory'),
    ('/cases/00000000-0000-0000-0000-000000000001/evidence/00000000-0000-0000-0000-000000000002/content',
     'Check the evidence record and custody','does not mean the record is absent','/evidence-inventory'),
    ('/cases/00000000-0000-0000-0000-000000000001/governance',
     'Review the case governance record','Do not infer that a deletion or hold took effect','/governance'),
    ('/cases/00000000-0000-0000-0000-000000000001/case-associations',
     'Review case association provenance','not proof that the cases share a cause','/case-associations'),
    ('/cases/00000000-0000-0000-0000-000000000001/report-history',
     'Review report history','omitted-record details','/report-history'),
    ('/oidc/start','Check organization sign-in','MFA policy','/login'),
    ('/oidc/callback','Check organization sign-in','do not reuse an expired callback','/audit'),
    ('/login','Check your local sign-in details','does not reveal which sign-in detail','/login'),
    ('/members/00000000-0000-0000-0000-000000000002/password',
     'Check the team member record','revokes that member’s old sessions','/members'),
    ('/sources','Check source health and coverage','does not prove current page visibility','/console-compatibility'),
    ('/console-compatibility','Check source health and coverage','do not broaden browser permissions','/sources'),
    ('/personal-providers/save','Check provider-key status','never displays the secret','/personal-providers'),
    ('/mcp/00000000-0000-0000-0000-000000000002/revoke',
     'Check the MCP connection record','missing confirmation as an unknown result','/audit'),
    ('/reviews/00000000-0000-0000-0000-000000000002/assign',
     'Check the saved operations record','before repeating a review or escalation','/operations'),
])
def test_recovery_guidance_names_saved_state_and_safe_next_step(path,title,detail,link):
    body=recovery_guidance(path)
    assert title in body
    assert detail in body
    assert link in body


def test_oidc_recovery_recommends_owner_check_without_local_password_retry():
    body=recovery_guidance('/oidc/callback')
    assert 'ask the installation owner' in body
    assert 'local passwords do not sign in to the workbench' in body
    assert 'does not reveal identity-provider claims' in body
    assert '/login' in body and '/audit' in body


def test_changed_evidence_returns_recovery_guidance_without_completion(tenant,cases,case,server):
    run=cases.begin_coordinator(tenant.token,case['id'],uuid4())
    cases.acquire(tenant.token,case['id'],uuid4(),'Generated later evidence','Generated fixture',approved=True)
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/coordinator/'+run['id']
    code,html,_=call(server,path+'/next',dict(csrf=token,sequence='1'),cookie=cookie)
    assert code==409 and 'evidence set changed' in html and 'create a new plan' in html
    assert cases.get_coordinator(tenant.token,run['id'])['completed_steps']==0


@pytest.mark.parametrize('change',['revoked','closed','expired'])
def test_plan_controls_recheck_current_session_case_and_expiry(tenant,cases,case,evidence,server,change):
    run=cases.begin_coordinator(tenant.token,case['id'],uuid4())
    cookie,token,_=connect(server)
    if change=='revoked': cases.logout(tenant.token)
    elif change=='closed':
        from gabriel.identity.actions import ActionService
        actions=ActionService(tenant.db.app,cases.store)
        actions.set_policy(tenant.token,distinct_approver=False)
        action=actions.propose_close(tenant.token,case['id'],uuid4(),'Generated reviewed closure for access test')
        actions.submit(tenant.token,action['id'])
        actions.approve(tenant.token,action['id'],action['digest'])
        cases.close_case(tenant.token,case['id'],approval_id=action['id'])
        assert cases.get_case(tenant.token,case['id'])['case']['state']=='closed'
    else:
        with owner_connection(tenant.db) as conn:
            conn.execute("UPDATE gabriel_identity.coordinator_runs SET created_at=clock_timestamp()-interval '2 minutes',expires_at=clock_timestamp()-interval '1 minute' WHERE id=%s",(run['id'],))
    path='/cases/'+str(case['id'])+'/coordinator/'+run['id']
    assert call(server,path+'/next',dict(csrf=token,sequence='1'),cookie=cookie)[0]==403
    with owner_connection(tenant.db) as conn:
        assert conn.execute('SELECT count(*) AS n FROM gabriel_identity.coordinator_claims WHERE run_id=%s',(run['id'],)).fetchone()['n']==0


@pytest.mark.parametrize('amount',['20','NaN','1e0','-1','0','0.0000001'])
def test_spending_form_refuses_invalid_or_excess_limit_without_change(tenant,server,amount):
    cookie,token,_=connect(server)
    fields=dict(csrf=token,month=amount,day='0.50',investigation='0.05',enabled='yes')
    assert call(server,'/spending/limits',fields,cookie=cookie)[0]==403
    assert ModelBudgetService(tenant.db.app).status(tenant.token)['limits']['month_microusd']==18000000


@pytest.mark.parametrize('boot',['viewer'],indirect=True)
def test_viewer_can_read_spending_but_cannot_change_it(tenant,server):
    cookie,token,_=connect(server)
    code,html,_=call(server,'/spending',cookie=cookie)
    assert code==200 and 'Save spending controls' not in html
    assert call(server,'/spending/limits',dict(csrf=token,month='1',day='0.1',investigation='0.01',enabled='no'),cookie=cookie)[0]==403
    assert ModelBudgetService(tenant.db.app).status(tenant.token)['limits']['enabled']


def test_spending_form_requires_current_cookie_csrf_and_exact_origin(tenant,server):
    cookie,token,_=connect(server)
    fields=dict(csrf=token,month='1',day='0.1',investigation='0.01',enabled='no')
    assert call(server,'/spending/limits',fields)[0]==403
    assert call(server,'/spending/limits',{**fields,'csrf':'wrong'},cookie=cookie)[0]==403
    assert call(server,'/spending/limits',fields,cookie=cookie,origin='https://unapproved.invalid')[0]==403
    assert ModelBudgetService(tenant.db.app).status(tenant.token)['limits']['enabled']


def test_https_case_report_custody_and_explicit_content_view(tenant,cases,case,evidence,server):
    cookie,token,headers=connect(server)
    assert all(value in headers['Set-Cookie'] for value in ('Secure','HttpOnly','SameSite=Strict','Path=/'))
    code,html,headers=call(server,'/cases',cookie=cookie)
    assert code==200 and str(tenant.org) in html and case['title'] in html
    assert headers['Cache-Control']=='no-store' and "default-src 'none'" in headers['Content-Security-Policy']
    assert tenant.token not in html and server['ticket'] not in html and CONTENT not in html
    path='/cases/'+str(case['id'])
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'unverified_supplied' in html and 'not performed' in html and CONTENT not in html
    code,report,headers=call(server,path+'/report',cookie=cookie)
    assert code==200 and headers['Content-Type']=='application/json'
    assert json.loads(report)['snapshot']['evidence'][0]['id']==str(evidence['id'])
    assert CONTENT not in report
    path+='/evidence/'+str(evidence['id'])
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'acquired' in html and CONTENT not in html
    assert call(server,path+'/content',cookie=cookie)[0]==403
    code,html,_=call(server,path+'/content',dict(csrf=token),cookie=cookie)
    assert code==200 and CONTENT in html
    assert cases.custody(tenant.token,evidence['id'])[-1]['event']=='accessed'
    code,html,_=call(server,'/audit',cookie=cookie)
    assert code==200 and 'evidence.accessed' in html and CONTENT not in html and tenant.token not in html
    code,html,_=call(server,'/sources',cookie=cookie)
    assert code==200 and 'No browser sessions recorded' in html
    assert 'Resume an interrupted investigation' in html and 'check capture receipts' in html
    assert call(server,'/disconnect',dict(csrf=token),cookie=cookie)[0]==200
    assert call(server,'/cases',cookie=cookie)[0]==403


@pytest.mark.parametrize('boot',['owner','viewer','analyst','admin'],indirect=True)
def test_provenance_screen_and_download_use_actual_case_metadata(tenant,cases,case,evidence,server,request):
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])
    if request.node.callspec.params['boot']=='viewer':
        assert call(server,path+'/relationships',cookie=cookie)[0]==403
        code,body,_=call(server,path+'/graph',cookie=cookie)
        assert code==403 and CONTENT not in body
    else:
        code,html,_=call(server,path+'/relationships',cookie=cookie)
        assert code==200 and 'Case provenance' in html and 'contains evidence' in html
        assert CONTENT not in html and tenant.token not in html
        code,body,headers=call(server,path+'/graph',cookie=cookie)
        graph=json.loads(body)['projection']
        assert code==200 and headers['Content-Type']=='application/json'
        assert {node['record_id'] for node in graph['nodes']}=={str(case['id']),str(evidence['id'])}
        assert graph['assessment']=='not_performed' and CONTENT not in body
    assert call(server,path+'/graph',dict(csrf=token),cookie=cookie)[0]==403
    password=secrets.token_urlsafe(24)
    organization,_=provision_organization(tenant.db.owner,'Generated foreign graph owner','owner',password)
    other=cases.login(organization,'owner',password).token
    other_case=cases.create_case(other,'Generated foreign graph case')
    for view in ('relationships','graph'):
        assert call(server,'/cases/'+str(other_case['id'])+'/'+view,cookie=cookie)[0]==403


def test_case_form_persists_one_case_under_concurrent_replay(tenant,cases,server):
    cookie,token,_=connect(server)
    code,html,_=call(server,'/cases/new',cookie=cookie)
    assert code==200
    nonce=re.search(r'name="nonce" value="([A-Za-z0-9_-]+)"',html)[1]
    fields=dict(csrf=token,nonce=nonce,title='Generated <script>alert(1)</script> case')
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(lambda _:call(server,'/cases',fields,cookie=cookie),range(2)))
    assert [row[0] for row in results]==[303,303]
    rows=cases.list_cases(tenant.token)
    assert len(rows)==1 and rows[0]['title']==fields['title']
    assert all(row[2]['Location']=='/cases/'+str(rows[0]['id']) for row in results)
    assert call(server,'/cases',dict(fields,title='Different generated case'),cookie=cookie)[0]==403
    code,html,_=call(server,'/cases/'+str(rows[0]['id']),cookie=cookie)
    assert code==200 and '<script>alert(1)</script>' not in html and '&lt;script&gt;' in html


def test_telemetry_specialist_forms_persist_history_with_csrf_and_role_checks(tenant,cases,case,server):
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/specialists'
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'No specialist assessments recorded' in html
    request=re.search(r'name="request_id" value="([0-9a-f-]+)"',html)[1]
    fields=dict(csrf=token,request_id=request,role='telemetry_health')
    assert call(server,path,dict(fields,csrf='bad'),cookie=cookie)[0]==403
    assert not cases.list_specialist_runs(tenant.token,case['id'])['runs']
    code,_,headers=call(server,path,fields,cookie=cookie)
    assert code==303
    code,html,_=call(server,headers['Location'],cookie=cookie)
    assert code==200 and 'Attacker status: unknown' in html and 'No model was called' in html
    assert CONTENT not in html and tenant.token not in html
    assert call(server,path,fields,cookie=cookie)[0]==303
    assert len(cases.list_specialist_runs(tenant.token,case['id'])['runs'])==1
    assert call(server,path,dict(fields,request_id=str(uuid4()),role='threat_hunting'),cookie=cookie)[0]==403


def test_memory_forms_require_review_and_forget_does_not_erase_source(tenant,cases,case,evidence,server):
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/memory'
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'No memory references recorded' in html and 'source evidence' in html
    request=re.search(r'name="request_id" value="([0-9a-f-]+)"',html)[1]
    fields=dict(csrf=token,request_id=request,evidence_id=str(evidence['id']),kind='fact',scope='case',topic='generated.web-memory',supersedes='')
    assert call(server,path+'/propose',dict(fields,csrf='bad'),cookie=cookie)[0]==403
    assert call(server,path+'/propose',fields,cookie=cookie)[0]==303
    record=cases.list_memory(tenant.token,case['id'])['records'][0]
    assert record['status']=='proposed' and not cases.retrieve_memory(tenant.token,case['id'])
    review=dict(csrf=token,memory_id=record['id'],decision='approved',expected_digest=record['source_digest'])
    assert call(server,path+'/review',review,cookie=cookie)[0]==403
    assert call(server,path+'/review',dict(review,acknowledged='yes'),cookie=cookie)[0]==303
    assert cases.retrieve_memory(tenant.token,case['id'])[0].metadata['id']==record['id']
    assert call(server,path+'/forget',dict(csrf=token,memory_id=record['id']),cookie=cookie)[0]==303
    assert not cases.retrieve_memory(tenant.token,case['id'])
    assert cases.read_evidence(tenant.token,evidence['id']).reveal()==CONTENT.encode()
    assert call(server,path+'/reset',dict(csrf=token,epoch='0'),cookie=cookie)[0]==303


@pytest.mark.parametrize('attack',['missing_csrf','wrong_origin','null_origin','duplicate_field','forwarding','wrong_host','query','cross_site','duplicate_cookie','get_body','json','unknown_route'])
def test_boundary_denials_do_not_create_case(tenant,cases,server,attack):
    cookie,token,_=connect(server)
    _,form,_=call(server,'/cases/new',cookie=cookie)
    nonce=re.search(r'name="nonce" value="([A-Za-z0-9_-]+)"',form)[1]
    path='/cases'
    fields=dict(csrf=token,nonce=nonce,title='Denied generated case')
    kwargs=dict(cookie=cookie)
    if attack=='missing_csrf': fields.pop('csrf')
    elif attack=='wrong_origin': kwargs['origin']='https://generated-hostile.invalid'
    elif attack=='null_origin': kwargs['origin']='null'
    elif attack=='duplicate_field': kwargs['raw']=urlencode(fields)+'&csrf='+token
    elif attack=='forwarding': kwargs['headers']={'X-Forwarded-Proto':'https'}
    elif attack=='wrong_host': kwargs['headers']={'Host':'generated-hostile.invalid'}
    elif attack=='query': path+='?ticket=blocked'
    elif attack=='cross_site': kwargs['headers']={'Sec-Fetch-Site':'cross-site'}
    elif attack=='duplicate_cookie': kwargs['cookie']=cookie+'; '+cookie
    elif attack=='get_body': kwargs.update(method='GET',raw='body')
    elif attack=='json': kwargs['headers']={'Content-Type':'application/json'}
    else: path='/admin/execute'
    assert call(server,path,fields,**kwargs)[0]==403
    assert not cases.list_cases(tenant.token)


def test_wrong_ticket_and_claim_replay(tenant,server):
    _,html,_=call(server,'/claim')
    token=csrf(html)
    assert call(server,'/claim',dict(csrf=token,ticket='gwt1_'+'a'*43))[0]==403
    cookie,_,_=connect(server)
    assert call(server,'/claim',dict(csrf=token,ticket=server['ticket']))[0]==403
    assert call(server,'/cases',cookie=cookie)[0]==200


def test_original_logout_denies_existing_cookie(tenant,cases,case,server):
    cookie,_,_=connect(server)
    cases.logout(tenant.token)
    code,html,_=call(server,'/cases/'+str(case['id']),cookie=cookie)
    assert code==403 and case['title'] not in html


def test_foreign_case_is_denied(tenant,cases,server):
    password=secrets.token_urlsafe(24)
    org,_=provision_organization(tenant.db.owner,'Generated foreign workbench','owner',password)
    foreign=cases.login(org,'owner',password).token
    case=cases.create_case(foreign,'Generated foreign case')
    cookie,_,_=connect(server)
    code,html,_=call(server,'/cases/'+str(case['id']),cookie=cookie)
    assert code==403 and case['title'] not in html


def test_audit_failure_cannot_issue_cookie(tenant,server):
    _,html,_=call(server,'/claim')
    audit_permission(tenant,False)
    try:
        code,_,headers=call(server,'/claim',dict(csrf=csrf(html),ticket=server['ticket']))
        assert code==503 and 'Set-Cookie' not in headers
    finally: audit_permission(tenant,True)
    assert connect(server)[0].startswith(COOKIE+'=')


def test_restart_cannot_resurrect_bootstrap(server):
    with pytest.raises(FileExistsError): load_workbench(server['directory']/'workbench.json')


def test_tls_requires_trust(server):
    with pytest.raises(ssl.SSLCertVerificationError): call(server,'/claim',trust=False)


@pytest.mark.parametrize('boot',['viewer'],indirect=True)
def test_viewer_can_read_metadata_but_not_create_or_reveal_content(tenant,cases,case,evidence,server):
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/evidence/'+str(evidence['id'])
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'View evidence content' not in html
    assert call(server,path+'/content',dict(csrf=token),cookie=cookie)[0]==403
    assert call(server,'/cases/new',cookie=cookie)[0]==403
    assert call(server,'/audit',cookie=cookie)[0]==403
    assert call(server,'/sources',cookie=cookie)[0]==200
    assert len(cases.list_cases(tenant.token))==1


def test_evidence_html_is_escaped(tenant,cases,case,server):
    content='<img src=x onerror=alert(1)> Generated hostile artifact'
    from uuid import uuid4
    artifact=cases.acquire(tenant.token,case['id'],uuid4(),content,'Generated HTML fixture',approved=True)
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/evidence/'+str(artifact['id'])+'/content'
    code,html,_=call(server,path,dict(csrf=token),cookie=cookie)
    assert code==200 and content not in html and '&lt;img src=x onerror=alert(1)&gt;' in html


def test_operator_cli_prepares_exclusive_private_files(tenant,boot,tmp_path):
    token=tmp_path/'operator-session'
    token.write_text(tenant.token)
    token.chmod(0o600)
    directory=tmp_path/'cli-workbench'
    command=[sys.executable,'-m','gabriel.identity.workbench_cli','prepare','--token-file',str(token),'--endpoint',boot['target'],'--directory',str(directory)]
    result=subprocess.run(command,capture_output=True,text=True,timeout=10)
    assert result.returncode==0 and tenant.token not in result.stdout+result.stderr
    original=(directory/'claim.json').read_bytes()
    assert directory.stat().st_mode&0o777==0o700
    assert (directory/'human.json').stat().st_mode&0o777==0o600
    assert subprocess.run(command,capture_output=True,timeout=10).returncode==1
    assert (directory/'claim.json').read_bytes()==original


@pytest.mark.parametrize('boot',['analyst'],indirect=True)
def test_analyst_has_personal_key_screen_and_agent_status_but_no_organization_key_access(tenant,case,evidence,server):
    cookie,token,_=connect(server)
    code,html,_=call(server,'/personal-providers',cookie=cookie)
    assert code==200 and 'Personal OpenRouter API key' in html
    assert all(text in html for text in ('Not added','No production configuration admitted','spending limits'))
    assert 'type="password" name="api_key"' in html and 'No automatic fallback' in html
    assert call(server,'/providers',cookie=cookie)[0]==403
    code,html,_=call(server,'/cases/'+str(case['id'])+'/agents',cookie=cookie)
    assert code==200 and 'qualification pending' in html
    assert 'Organization key' not in html and 'My personal key' in html
    assert call(server,'/personal-providers/revoke',dict(csrf='wrong'),cookie=cookie)[0]==403
    assert call(server,'/personal-providers/revoke',dict(csrf=token),cookie=cookie)[0]==303


@pytest.mark.parametrize("picker",[False,True])
def test_workbench_pairs_selected_tab_over_tls_and_proves_stop(tenant,cases,case,server,context,payload,picker):
    from testing.gabriel_identity.test_browser_gateway_integration import ORIGIN,call as extension_call
    from testing.gabriel_identity.test_browser_observations_integration import CONTENT as OBSERVATION_TEXT

    cookie,csrf_token,_=connect(server)
    case_path='/cases/'+str(case['id'])
    path=case_path+'/connect-tab'
    for entry in (case_path,case_path+'/gabriel'):
        code,html,_=call(server,entry,cookie=cookie)
        link='<a href="'+path+'">'
        assert code==200 and html.count(link)==1
        if entry==case_path:
            # The connection card leads the case workspace. Chat keeps its inline link.
            assert '<nav class="case-links" aria-label="Case workspace">'+link+'<strong>Connect a browser tab</strong>' in html
        else:
            assert link+'Connect a browser tab</a>' in html
    assert 'No confirmed capture is saved for this case' in call(server,path,cookie=cookie)[1]
    fields={'csrf':csrf_token,'extension_id':ORIGIN.rsplit('/',1)[1]}
    assert call(server,path+'/start',fields)[0]==403
    assert call(server,path+'/start',dict(fields,csrf='bad'),cookie=cookie)[0]==403
    code,html,headers=call(server,path+'/start',fields,cookie=cookie)
    assert code==200 and headers['Cache-Control']=='no-store'
    ticket=re.search(r'<code>(gbc1_[A-Za-z0-9_-]{43})</code>',html)[1]
    claim={'ticket':ticket,'context':context}
    assert extension_call(server,'claim',claim)[0]==403
    assert extension_call(server,'workbench-offer',claim,origin='https://example.invalid')[0]==403
    assert extension_call(server,'workbench-offer',claim,host='proxy.invalid')[0]==403
    assert extension_call(server,'workbench-offer',dict(claim,content=OBSERVATION_TEXT))[0]==403
    assert extension_call(server,'workbench-offer',dict(claim,ticket='bad'))[0]==403
    assert extension_call(server,'workbench-offer',claim,sec_fetch_site='same-site')[0]==403
    assert extension_call(server,'workbench-offer',claim)[0]==200
    assert extension_call(server,'workbench-offer',claim)[0]==403
    other_case=cases.create_case(tenant.token,'Case not approved for pairing')
    assert call(server,'/cases/'+str(other_case['id'])+'/connect-tab/approve',
        {'csrf':csrf_token,'observe':'yes'},cookie=cookie)[0]==403
    assert call(server,path+'/approve',{'csrf':csrf_token},cookie=cookie)[0]==403
    assert extension_call(server,'claim',claim)[0]==403
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Before you approve this capture' in html and ticket not in html
    assert 'Signed-in role:' in html and 'Selected source:' in html and 'read-only browser.observe' in html
    assert 'Connection code expires in about' in html and 'Selected AI route check' in html
    assert 'Check selected AI route' in html and 'Configuration fingerprint' in html
    assert 'Budget period' in html and 'Capture consent is not yet granted' in html
    assert 'Separate AI-sharing consent is not granted' in html and 'No model call or external action' in html
    assert OBSERVATION_TEXT not in html
    approval={'csrf':csrf_token,'observe':'yes'}
    if picker:
        assert call(server,path+'/approve',dict(approval,picker_ticket='bad'),cookie=cookie)[0]==403
        approval['picker_ticket']=ticket
    code,_,headers=call(server,path+'/approve',approval,cookie=cookie)
    assert code==303 and headers['Location']==path
    assert extension_call(server,'claim',dict(claim,context=dict(context,document_id=str(uuid4()))))[0]==403
    code,response,headers=extension_call(server,'claim',claim)
    assert code==200 and headers['Access-Control-Allow-Origin']==ORIGIN
    assert response['result']['case_id']==str(case['id']) and response['result']['ai_review_enabled'] is False
    assert response['result']['scheduled_review_enabled'] is False
    assert tenant.token not in json.dumps(response) and cookie not in json.dumps(response)
    peer=response['result']['token']
    assert extension_call(server,'claim',claim)[0]==403
    assert extension_call(server,'navigation-plan',{'context':context},peer)[0]==403
    assert extension_call(server,'ai-review',{},peer)[0]==403
    code,response,_=extension_call(server,'observe',payload,peer)
    assert code==200 and response['result']['source_verified'] is False
    assert cases.read_evidence(tenant.token,response['result']['evidence_id']).reveal()==OBSERVATION_TEXT.encode()
    code,overview,_=call(server,'/operations',cookie=cookie)
    assert code==200 and 'Recent saved capture' in overview
    assert OBSERVATION_TEXT not in overview
    evidence_path=case_path+'/evidence/'+response['result']['evidence_id']
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Paired; visibility unconfirmed' in html
    assert 'href="'+evidence_path+'"' in html and OBSERVATION_TEXT not in html
    other_path='/cases/'+str(other_case['id'])+'/connect-tab'
    code,html,_=call(server,other_path,cookie=cookie)
    assert code==200 and 'No confirmed capture is saved for this case' in html
    assert response['result']['evidence_id'] not in html
    with owner_connection(tenant.db) as conn:
        # Historical fixture only, consistent with the browser clock-fault tests.
        conn.execute('ALTER TABLE gabriel_identity.browser_leases DISABLE TRIGGER require_browser_lease_transition')
        conn.execute("""UPDATE gabriel_identity.browser_leases SET created_at=created_at-interval '60 seconds',
            last_seen=last_seen-interval '60 seconds',expires_at=expires_at-interval '60 seconds'
            WHERE organization_id=%s AND case_id=%s""",(tenant.org,case['id']))
        conn.execute('ALTER TABLE gabriel_identity.browser_leases ENABLE TRIGGER require_browser_lease_transition')
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'No recent heartbeat' in html
    assert 'Stop or cancel this connection' in html and 'pair a fresh tab' in html and 'href="'+evidence_path+'"' in html
    assert call(server,path+'/start',fields,cookie=cookie)[0]==403
    assert call(server,path+'/stop',{'csrf':csrf_token},cookie=cookie)[0]==303
    assert extension_call(server,'observe',payload,peer)[0]==403
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Generate a connection code' in html
    assert 'Last confirmed capture in this case' in html and 'href="'+evidence_path+'"' in html
    assert ticket not in html and OBSERVATION_TEXT not in html


def test_parallel_member_pairings_route_offers_and_claims_by_ticket(tenant,cases,case,server,context):
    from testing.gabriel_identity.test_browser_gateway_integration import ORIGIN,call as extension_call

    owner_cookie,owner_csrf,_=connect(server)
    password=secrets.token_urlsafe(24)
    cases.create_member(tenant.token,'parallel-browser-admin',password,'admin')
    code,login_page,_=call(server,'/login')
    assert code==200
    code,_,headers=call(server,'/login',dict(csrf=csrf(login_page),organization_id=str(tenant.org),
        username='parallel-browser-admin',password=password))
    assert code==303 and headers['Location']=='/cases'
    admin_cookie=headers['Set-Cookie'].split(';',1)[0]
    code,admin_page,_=call(server,'/cases',cookie=admin_cookie)
    assert code==200
    admin_csrf=csrf(admin_page)

    pairs=[]
    for cookie,token in ((owner_cookie,owner_csrf),(admin_cookie,admin_csrf)):
        path='/cases/'+str(case['id'])+'/connect-tab'
        code,html,headers=call(server,path+'/start',dict(csrf=token,extension_id=ORIGIN.rsplit('/',1)[1]),cookie=cookie)
        assert code==200 and headers['Cache-Control']=='no-store'
        ticket=re.search(r'<code>(gbc1_[A-Za-z0-9_-]{43})</code>',html)[1]
        code,html,_=call(server,path,cookie=cookie)
        assert code==200 and ticket not in html
        payload={'ticket':ticket,'context':context}
        code,response,_=extension_call(server,'workbench-offer',payload)
        assert code==200 and response['status']=='ok'
        pairs.append((cookie,token,path,payload))

    for cookie,token,path,_ in pairs:
        code,_,headers=call(server,path+'/approve',dict(csrf=token,observe='yes'),cookie=cookie)
        assert code==303 and headers['Location']==path

    claims=[]
    for _,_,_,payload in pairs:
        code,response,_=extension_call(server,'claim',payload)
        assert code==200 and response['status']=='ok'
        claims.append(response['result'])
    assert claims[0]['case_id']==claims[1]['case_id']==str(case['id'])
    assert claims[0]['token']!=claims[1]['token']


@pytest.mark.parametrize('boot',['viewer'],indirect=True)
def test_viewer_cannot_open_workbench_pairing(tenant,cases,case,server):
    cookie,csrf_token,_=connect(server)
    path='/cases/'+str(case['id'])
    assert 'Connect a browser tab' not in call(server,path,cookie=cookie)[1]
    assert call(server,path+'/connect-tab',cookie=cookie)[0]==403
    assert call(server,path+'/connect-tab/start',{'csrf':csrf_token,'extension_id':'a'*32},cookie=cookie)[0]==403


def test_activity_refresh_is_opt_in_and_status_stays_case_scoped(tenant,case,server):
    cookie,_,_=connect(server)
    path='/cases/'+str(case['id'])+'/gabriel/activity'
    code,body,headers=call(server,path,cookie=cookie)
    assert code==200 and 'http-equiv="refresh"' not in body
    assert 'id="live-updates" aria-pressed="false"' in body and 'Refresh activity' in body
    assert "connect-src 'self'" in headers['Content-Security-Policy']
    status=path+'/status'
    assert call(server,status)[0]==403
    assert call(server,status,cookie=cookie,headers={'Sec-Fetch-Site':'cross-site'})[0]==403
    assert call(server,status,{},cookie=cookie)[0]==403
    assert call(server,'/cases/'+str(uuid4())+'/gabriel/activity/status',cookie=cookie)[0]==403
    code,body,headers=call(server,status,cookie=cookie)
    assert code==200 and headers['Content-Type']=='application/json' and headers['Cache-Control']=='no-store'
    data=json.loads(body)
    assert list(data)==['checked_at','runs','next_after','truncated'] and data['runs']==[] and data['next_after'] is None and data['truncated'] is False
    assert '+00:00' in data['checked_at'] and tenant.token not in body and cookie not in body


@pytest.mark.parametrize('boot',['viewer'],indirect=True)
def test_viewer_cannot_get_investigation_status(case,server):
    cookie,_,_=connect(server)
    path='/cases/'+str(case['id'])+'/gabriel/activity'
    assert call(server,path,cookie=cookie)[0]==403
    assert call(server,path+'/status',cookie=cookie)[0]==403


def test_activity_status_exposes_only_saved_state_and_report_id():
    from gabriel.identity.workbench import activity_status
    record=dict(id=str(uuid4()),state='reporting',updated_at='2026-12-06T02:00:00+00:00',
        report_answer_evidence_id=None,question='Do not export the question from this endpoint',
        activity={'delegated_roles':['alert_triage','dfir_evidence'],
                  'specialists':[{'role':'alert_triage','state':'running'},{'role':'dfir_evidence','state':'selected'}]})
    result=activity_status(record,('alert_triage','dfir_evidence','recovery_learning'))
    assert result['specialists']=={'alert_triage':'running','dfir_evidence':'Selected; no start recorded',
        'recovery_learning':'Not assigned for this evidence scope'}
    assert 'question' not in result and 'activity' not in result and result['report_evidence_id'] is None


@pytest.mark.parametrize('boot',['owner','viewer'],indirect=True)
def test_evidence_inventory_pages_metadata_without_loading_bodies(tenant,cases,case,server):
    private_label='private label should not appear in inventory'
    for _ in range(21):
        cases.acquire(tenant.token,case['id'],uuid4(),CONTENT,private_label,approved=True)
    other_case=cases.create_case(tenant.token,'Unrelated case')
    other=cases.acquire(tenant.token,other_case['id'],uuid4(),CONTENT,'Separate case',approved=True)
    ordered=[str(row['id']) for row in reversed(cases.get_case(tenant.token,case['id'])['evidence'])]
    cookie,token,_=connect(server)
    case_path='/cases/'+str(case['id'])
    path=case_path+'/evidence-inventory'
    code,html,_=call(server,case_path,cookie=cookie)
    assert code==200 and path in html
    assert call(server,path)[0]==403
    assert call(server,path,dict(csrf=token),cookie=cookie)[0]==403
    code,html,_=call(server,path+'/ready',cookie=cookie)
    assert code==200 and 'Evidence inventory' in html
    assert CONTENT not in html and private_label not in html and str(other['id']) not in html
    hrefs=re.findall(r'/evidence/([0-9a-f-]{36})"',html)
    assert hrefs==ordered[:20]
    next_path=path+'/ready/after/'+ordered[19]
    assert next_path in html
    code,html,_=call(server,next_path,cookie=cookie)
    assert code==200 and re.findall(r'/evidence/([0-9a-f-]{36})"',html)==ordered[20:]
    assert 'Next evidence page' not in html
    code,html,_=call(server,path+'/pending',cookie=cookie)
    assert code==200
    assert 'No evidence records match this search and status on this page.' in html
    for invalid in (path+'/unknown',path+'/ready/'+str(other['id']),path+'/all/'+str(uuid4())):
        assert call(server,invalid,cookie=cookie)[0]==403
    assert call(server,case_path+'/evidence/'+ordered[0],cookie=cookie)[0]==200


def test_workbench_acquires_exact_consented_text_evidence(tenant,cases,case,evidence,server):
    cookie,token,_=connect(server)
    base='/cases/'+str(case['id'])
    code,html,_=call(server,base,cookie=cookie)
    assert code==200 and 'Acquire evidence' in html and 'unverified case evidence' in html
    ingestion=str(uuid4())
    content='Generated pasted evidence\nwith unicode ✓'
    fields=dict(csrf=token,ingestion_id=ingestion,source_label='Analyst supplied paste',
        source_event_time='2026-01-02T03:04:05+00:00',redaction_state='user_declared_redacted',
        parent_id=str(evidence['id']),content=content,confirm='yes')
    for denied in (dict(fields,confirm='no'),dict(fields,ingestion_id='not-a-uuid'),
                   dict(fields,source_event_time='2026-01-02 03:04:05'),dict(fields,parent_id=str(uuid4()))):
        assert call(server,base+'/acquire',denied,cookie=cookie)[0]==403
    code,_,headers=call(server,base+'/acquire',fields,cookie=cookie)
    assert code==303
    location=headers['Location']
    assert location.startswith(base+'/evidence/')
    artifact_id=location.rsplit('/',1)[1]
    artifact=cases.read_evidence(tenant.token,artifact_id)
    assert artifact.reveal().decode()==content
    row=next(row for row in cases.get_case(tenant.token,case['id'])['evidence'] if str(row['id'])==artifact_id)
    assert row['source_label']=='Analyst supplied paste' and row['parent_id']==evidence['id']
    assert row['redaction_state']=='user_declared_redacted' and row['source_verified'] is False
    assert call(server,base+'/acquire',fields,cookie=cookie)[2]['Location']==location
    assert call(server,base+'/acquire',dict(fields,content=content+' changed'),cookie=cookie)[0]==403
    assert content not in call(server,base,cookie=cookie)[1]
    code,html,_=call(server,location,cookie=cookie)
    assert code==200 and 'Custody event' in html and content not in html


@pytest.mark.parametrize('boot',['viewer'],indirect=True)
def test_viewer_cannot_acquire_workbench_evidence(case,server):
    cookie,token,_=connect(server)
    base='/cases/'+str(case['id'])
    code,html,_=call(server,base,cookie=cookie)
    assert code==200 and 'Acquire evidence' not in html
    assert call(server,base+'/acquire',dict(csrf=token,ingestion_id=str(uuid4()),source_label='Viewer denied',
        source_event_time='',redaction_state='not_redacted',parent_id='',content='denied',confirm='yes'),cookie=cookie)[0]==403


@pytest.mark.parametrize('boot',['owner','viewer'],indirect=True)
def test_sanitized_case_report_limits_fields_and_verifies_custody(tenant,cases,case,server,request):
    from hashlib import sha256
    from gabriel.identity.evidence_store import canonical
    private_label='internal source label not safe to share'
    evidence=cases.acquire(tenant.token,case['id'],uuid4(),CONTENT,private_label,approved=True)
    other=cases.create_case(tenant.token,'Unrelated case')
    cases.acquire(tenant.token,other['id'],uuid4(),CONTENT,'Separate case',approved=True)
    cookie,token,_=connect(server)
    base='/cases/'+str(case['id'])
    route=base+'/sanitized-report'
    assert route in call(server,base,cookie=cookie)[1]
    assert call(server,route)[0]==403
    assert call(server,route,dict(csrf=token),cookie=cookie)[0]==403
    code,raw,headers=call(server,route,cookie=cookie)
    assert code==200 and headers['Content-Type']=='application/json'
    assert headers['Content-Disposition']==f'attachment; filename="gabriel-sanitized-{case["id"]}.json"'
    for withheld in (CONTENT,private_label,case['title'],str(other['id']),str(tenant.org),str(tenant.owner)):
        assert withheld not in raw
    report=json.loads(raw)
    snapshot=report['snapshot']
    assert report['digest']==sha256(canonical(snapshot)).hexdigest()
    assert snapshot['purpose']=='sanitized-case-metadata-v1' and snapshot['case_id']==str(case['id'])
    assert [item['id'] for item in snapshot['evidence']]==[str(evidence['id'])]
    assert set(snapshot['evidence'][0])=={'id','state','storage_state','source_kind','collected_at',
                                        'custody_chain','content_integrity'}
    assert [event['sequence'] for event in snapshot['custody']]==[1,2]
    assert all(event['evidence_id']==str(evidence['id']) and len(event['event_hash'])==64
               for event in snapshot['custody'])
    detail_route=base+'/report'
    _,case_page,_=call(server,base,cookie=cookie)
    if request.node.callspec.params['boot']=='viewer':
        assert 'Download detailed metadata (includes labels)' not in case_page
        code,denied,_=call(server,detail_route,cookie=cookie)
        assert code==403 and private_label not in denied
        code,denied,_=call(server,base+'/graph',cookie=cookie)
        assert code==403 and private_label not in denied
        code,denied,_=call(server,base+'/relationships',cookie=cookie)
        assert code==403 and private_label not in denied
    else:
        assert 'Download detailed metadata (includes labels)' in case_page
        code,detailed,_=call(server,detail_route,cookie=cookie)
        assert code==200 and private_label in detailed


def test_operations_overview_is_read_only_with_distinct_case_signals(tenant,cases,server):
    cookie,token,_=connect(server)
    assert call(server,'/operations')[0]==403
    assert call(server,'/operations',dict(csrf=token),cookie=cookie)[0]==403
    code,html,_=call(server,'/operations',cookie=cookie)
    assert code==200 and 'No open cases' in html
    case=cases.create_case(tenant.token,'Generated <operations> case',purpose='performance_test')
    cases.assign_case(tenant.token,case['id'],uuid4(),tenant.owner)
    password=secrets.token_urlsafe(24)
    org,_=provision_organization(tenant.db.owner,'Generated foreign operations','owner',password)
    foreign=cases.login(org,'owner',password).token
    foreign_case=cases.create_case(foreign,'Generated foreign operations case')
    code,html,headers=call(server,'/operations',cookie=cookie)
    assert code==200 and 'Operations overview' in html and headers['Cache-Control']=='no-store'
    assert '<th scope="col">Priority</th><th scope="col">Exposure</th><th scope="col">Confidence</th>' in html
    assert 'Generated &lt;operations&gt; case</a> (performance test)' in html
    assert 'No run recorded' in html and 'No capture recorded' in html and 'Snapshot as of' in html
    assert '<td>Not recorded</td><td>Not assessed</td><td>Not assessed</td>' in html
    assert '<td>Unassigned</td>' not in html
    assert foreign_case['title'] not in html and str(foreign_case['id']) not in html


def test_operations_overview_shows_only_human_recorded_case_link_candidates(tenant,cases,case,evidence,server):
    from gabriel.identity.case_workflow import organization_case_association_candidates,record_case_association
    from gabriel.identity.service import AccessDenied

    other=cases.create_case(tenant.token,'Generated second investigation')
    other_evidence=cases.acquire(tenant.token,other['id'],uuid4(),'Generated correlated-source bytes',
        'Generated test source',approved=True)
    record_case_association(cases,tenant.token,case['id'],other['id'],evidence['id'],other_evidence['id'],0,
        'candidate','Generated analyst-reviewed lead',review_confidence='high')
    rows,truncated=organization_case_association_candidates(cases,tenant.token)
    assert len(rows)==1 and not truncated
    assert rows[0]['title_a'] in {case['title'],other['title']}
    assert rows[0]['title_b'] in {case['title'],other['title']}
    assert rows[0]['review_confidence']=='high' and rows[0]['rationale']=='Generated analyst-reviewed lead'
    cookie,_,_=connect(server)
    code,html,_=call(server,'/operations',cookie=cookie)
    assert code==200 and 'Manually recorded candidate case links' in html
    assert 'do not establish a shared entity, incident, cause' in html
    assert 'Generated second investigation' in html and 'Reviewer confidence' in html
    password=secrets.token_urlsafe(24)
    cases.create_member(tenant.token,'generated-association-viewer',password,'viewer')
    viewer=cases.login(tenant.org,'generated-association-viewer',password).token
    with pytest.raises(AccessDenied): organization_case_association_candidates(cases,viewer)


def test_operations_bundle_omits_withdrawn_case_links(tenant,cases,case,evidence):
    from gabriel.identity.case_workflow import organization_case_association_candidates,record_case_association

    other=cases.create_case(tenant.token,'Generated withdrawn-link case')
    other_evidence=cases.acquire(tenant.token,other['id'],uuid4(),'Generated withdrawn-link source',
        'Generated test source',approved=True)
    record_case_association(cases,tenant.token,case['id'],other['id'],evidence['id'],other_evidence['id'],0,
        'candidate','Generated candidate for withdrawal',review_confidence='moderate')
    record_case_association(cases,tenant.token,case['id'],other['id'],evidence['id'],other_evidence['id'],1,
        'withdrawn','Generated reviewer withdrew candidate')
    rows,truncated=organization_case_association_candidates(cases,tenant.token)
    assert rows==[] and not truncated


@pytest.mark.parametrize('boot',['viewer'],indirect=True)
def test_operations_overview_hides_analyst_queue_from_viewers(case,server):
    cookie,_,_=connect(server)
    for path in ('/operations/reminders','/operations/notifications'):
        assert call(server,path,cookie=cookie)[0]==403
    assert 'href="/operations"' not in call(server,'/cases',cookie=cookie)[1]
    code,html,_=call(server,'/operations',cookie=cookie)
    assert code==403 and case['title'] not in html


def test_review_inbox_displays_local_proposal_without_approving_it(tenant,cases,case,evidence,server):
    from gabriel.identity.actions import ActionService
    actions=ActionService(tenant.db.app,cases.store)
    cookie,token,_=connect(server)
    assert call(server,'/reviews')[0]==403
    assert 'No pending local case-closure requests' in call(server,'/reviews',cookie=cookie)[1]
    actions.set_policy(tenant.token,distinct_approver=True)
    item=actions.propose_close(tenant.token,case['id'],uuid4(),'Generated <review> rationale')
    path='/reviews/'+str(item['id'])
    assert path not in call(server,'/reviews',cookie=cookie)[1]
    actions.submit(tenant.token,item['id'])
    code,html,_=call(server,'/reviews',cookie=cookie)
    assert code==200 and path in html and 'Pending; recheck in detail' in html
    assert 'rationale' not in html
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Generated &lt;review&gt; rationale' in html
    assert '/cases/'+str(case['id'])+'/evidence/'+str(evidence['id']) in html
    assert 'A different owner or administrator' in html and CONTENT not in html
    assert 'Approve this proposal' not in html
    assert call(server,path,dict(csrf=token,digest=item['digest'],decision='approve',confirm='yes'),cookie=cookie)[0]==403
    assert call(server,path,dict(csrf=token),cookie=cookie)[0]==403
    assert actions.get_action(tenant.token,item['id'])['state']=='pending_approval'
    assert cases.get_case(tenant.token,case['id'])['case']['state']=='open'
    actions.set_policy(tenant.token,distinct_approver=False)
    assert 'Blocked: policy or requester changed' in call(server,path,cookie=cookie)[1]


def test_workbench_case_closure_review_execution_and_replay(tenant,cases,case,evidence,server):
    from gabriel.identity.actions import ActionService
    actions=ActionService(tenant.db.app,cases.store)
    actions.set_policy(tenant.token,distinct_approver=True)
    cookie,token,_=connect(server)
    base='/cases/'+str(case['id'])
    code,html,_=call(server,base,cookie=cookie)
    assert code==200 and 'Propose case closure' in html
    proposal_fields=dict(csrf=token,request_id=str(uuid4()),rationale='Generated reviewed case closure',confirm='yes')
    assert call(server,base+'/close/propose',dict(proposal_fields,confirm='no'),cookie=cookie)[0]==403
    assert call(server,base+'/close/propose',dict(proposal_fields,rationale=''),cookie=cookie)[0]==403
    code,_,headers=call(server,base+'/close/propose',proposal_fields,cookie=cookie)
    assert code==303 and headers['Location'].startswith(base+'/close/')
    detail_path=headers['Location']
    assert call(server,base+'/close/propose',proposal_fields,cookie=cookie)[2]['Location']==detail_path
    assert call(server,base+'/close/propose',dict(proposal_fields,rationale='Changed rationale'),cookie=cookie)[0]==403
    code,html,_=call(server,detail_path,cookie=cookie)
    assert code==200 and 'Submit for human review' in html and 'Generated reviewed case closure' in html
    digest=re.search(r'name="digest" value="([a-f0-9]{64})"',html)[1]
    action_id=detail_path.rsplit('/',1)[1]
    submit=dict(csrf=token,digest=digest,confirm='yes')
    assert call(server,detail_path+'/submit',dict(submit,digest='0'*64),cookie=cookie)[0]==403
    assert call(server,detail_path+'/submit',dict(submit,confirm='no'),cookie=cookie)[0]==403
    assert call(server,detail_path+'/submit',submit,cookie=cookie)[0]==303
    assert actions.get_action(tenant.token,action_id)['state']=='pending_approval'
    password=secrets.token_urlsafe(24)
    cases.create_member(tenant.token,'closure-review-admin',password,'admin')
    code,login_html,_=call(server,'/login')
    assert code==200
    code,_,headers=call(server,'/login',dict(csrf=csrf(login_html),organization_id=str(tenant.org),
        username='closure-review-admin',password=password))
    assert code==303
    reviewer_cookie=headers['Set-Cookie'].split(';',1)[0]
    review_path='/reviews/'+action_id
    code,review_html,_=call(server,review_path,cookie=reviewer_cookie)
    assert code==200 and 'Approve this proposal' in review_html
    reviewer_token=csrf(review_html)
    code,html,_=call(server,review_path,dict(csrf=reviewer_token,digest=digest,decision='approve',confirm='yes'),cookie=reviewer_cookie)
    assert code==200 and 'Decision recorded: approved' in html
    code,html,_=call(server,detail_path,cookie=cookie)
    assert code==200 and 'Close this Gabriel case' in html
    execute=dict(csrf=token,digest=digest,confirm='yes')
    assert call(server,detail_path+'/execute',dict(execute,digest='f'*64),cookie=cookie)[0]==403
    assert call(server,detail_path+'/execute',execute,cookie=cookie)[0]==303
    assert cases.get_case(tenant.token,case['id'])['case']['state']=='closed'
    assert call(server,detail_path+'/execute',execute,cookie=cookie)[0]==303
    code,html,_=call(server,detail_path,cookie=cookie)
    assert code==200 and 'Execution receipt' in html and 'Result state: closed' in html
    with owner_connection(tenant.db) as conn:
        count=conn.execute("SELECT count(*) AS n FROM gabriel_identity.audit_events WHERE event='case.closed' AND target_id=%s",(case['id'],)).fetchone()['n']
    assert count==1
    assert cases.read_evidence(tenant.token,evidence['id']).reveal()==CONTENT.encode()


@pytest.mark.parametrize('boot',['viewer'],indirect=True)
def test_viewer_cannot_use_case_closure_controls(case,server):
    cookie,token,_=connect(server)
    base='/cases/'+str(case['id'])
    code,html,_=call(server,base,cookie=cookie)
    assert code==200 and 'Propose case closure' not in html
    assert call(server,base+'/close/propose',dict(csrf=token,request_id=str(uuid4()),rationale='Viewer denied',confirm='yes'),cookie=cookie)[0]==403


@pytest.mark.parametrize('boot',['viewer','analyst'],indirect=True)
def test_review_inbox_never_shows_other_analysts_request(tenant,cases,case,evidence,server,request):
    from gabriel.identity.actions import ActionService
    actions=ActionService(tenant.db.app,cases.store)
    actions.set_policy(tenant.token)
    item=actions.propose_close(tenant.token,case['id'],uuid4(),'Do not display this request across analyst scopes')
    actions.submit(tenant.token,item['id'])
    cookie,_,_=connect(server)
    code,html,_=call(server,'/reviews',cookie=cookie)
    assert code==(403 if request.node.callspec.params['boot']=='viewer' else 200)
    assert str(item['id']) not in html
    assert call(server,'/reviews/'+str(item['id']),cookie=cookie)[0]==403


def test_team_access_changes_are_scoped_and_require_fresh_login(tenant,cases,server):
    from gabriel.identity.service import AuthenticationDenied
    cookie,csrf_token,_=connect(server)
    password=secrets.token_urlsafe(24)
    analyst=cases.create_member(tenant.token,'pilot-analyst',password,'analyst')
    viewer=cases.create_member(tenant.token,'pilot-viewer',password,'viewer')
    admin=cases.create_member(tenant.token,'pilot-admin',password,'admin')
    old=cases.login(tenant.org,'pilot-analyst',password).token
    org,foreign=provision_organization(tenant.db.owner,'Separate identity test fixture','foreign-owner',password)
    foreign_token=cases.login(org,'foreign-owner',password).token
    foreign_viewer=cases.create_member(foreign_token,'foreign-viewer',password,'viewer')
    code,html,_=call(server,'/members',cookie=cookie)
    assert code==200 and 'Team members can sign in to this local workbench independently' in html and 'Disconnect ends only the current session' in html
    assert 'Disable pilot-analyst' in html and 'Disable pilot-viewer' in html
    assert 'Disable pilot-admin' not in html and 'foreign-viewer' not in html
    base='/members/'
    fields=dict(csrf=csrf_token,access='disable',confirm='yes')
    path=base+str(analyst)+'/access'
    assert call(server,path,cookie=cookie)[0]==403
    assert call(server,path,dict(fields,csrf='wrong'),cookie=cookie)[0]==403
    assert call(server,path,dict(csrf=csrf_token,access='disable'),cookie=cookie)[0]==403
    assert call(server,path,dict(fields,role='owner'),cookie=cookie)[0]==403
    for denied in (tenant.owner,admin,foreign,foreign_viewer):
        assert call(server,base+str(denied)+'/access',fields,cookie=cookie)[0]==403
    assert cases.whoami(old).role=='analyst'
    code,_,headers=call(server,path,fields,cookie=cookie)
    assert code==303 and headers['Location']=='/members'
    assert 'Enable pilot-analyst' in call(server,'/members',cookie=cookie)[1]
    with pytest.raises(AuthenticationDenied):
        cases.whoami(old)
    with pytest.raises(AuthenticationDenied):
        cases.login(tenant.org,'pilot-analyst',password)
    assert call(server,path,dict(fields,access='enable'),cookie=cookie)[0]==303
    with pytest.raises(AuthenticationDenied):
        cases.whoami(old)
    assert cases.whoami(cases.login(tenant.org,'pilot-analyst',password).token).role=='analyst'
    ep=base+str(viewer)+'/access'
    assert call(server,ep,fields,cookie=cookie)[0]==303
    with pytest.raises(AuthenticationDenied):
        cases.login(tenant.org,'pilot-viewer',password)
    assert cases.whoami(foreign_token).role=='owner'


@pytest.mark.parametrize('boot',['owner','admin'],indirect=True)
def test_local_sign_in_overview_is_scoped_and_excludes_expired_and_revoked(tenant,cases,server):
    password=secrets.token_urlsafe(24)
    analyst=cases.create_member(tenant.token,'session-report-analyst',password,'analyst')
    expired=cases.create_member(tenant.token,'session-report-expired',password,'viewer')
    revoked=cases.create_member(tenant.token,'session-report-revoked',password,'viewer')
    first=cases.login(tenant.org,'session-report-analyst',password).token
    cases.login(tenant.org,'session-report-analyst',password)
    cases.login(tenant.org,'session-report-expired',password)
    revoked_token=cases.login(tenant.org,'session-report-revoked',password).token
    with owner_connection(tenant.db) as conn:
        conn.execute("""UPDATE gabriel_identity.sessions SET
            created_at=clock_timestamp()-interval '2 hours', expires_at=clock_timestamp()-interval '1 hour'
            WHERE organization_id=%s AND user_id=%s""",(tenant.org,expired))
    cases.logout(revoked_token)
    other_org,_=provision_organization(tenant.db.owner,'Separate sign-in fixture','foreign-owner',password)
    other_token=cases.login(other_org,'foreign-owner',password).token
    cases.create_member(other_token,'foreign-analyst',password,'analyst')
    cases.login(other_org,'foreign-analyst',password)
    cookie,csrf_token,_=connect(server)
    path='/members/sessions'
    assert path in call(server,'/members',cookie=cookie)[1]
    assert call(server,path)[0]==403 and call(server,path,dict(csrf=csrf_token),cookie=cookie)[0]==403
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Local sign-in overview' in html
    assert '>Analyst</td><td>1</td><td>1</td><td>2<' in html
    assert '>Viewer</td><td>2</td><td>0</td><td>0<' in html
    assert 'do not show who is online' in html and 'not available here' in html
    assert not any(s in html for s in (first,str(analyst),str(revoked),'session-report-analyst','foreign-analyst'))
    cases.set_pilot_member_access(tenant.token,analyst,False)
    assert '>Analyst</td><td>0</td><td>0</td><td>0<' in call(server,path,cookie=cookie)[1]
    cases.set_pilot_member_access(tenant.token,analyst,True)
    assert '>Analyst</td><td>1</td><td>0</td><td>0<' in call(server,path,cookie=cookie)[1]


@pytest.mark.parametrize('boot',['analyst','viewer'],indirect=True)
def test_local_team_roles_cannot_manage_accounts_and_revoked_claim_stops(tenant,cases,server):
    cookie,csrf_token,_=connect(server)
    path='/members'
    role=next(row for row in cases.list_members(tenant.token) if row['username']=='workbench-viewer')
    assert role['role'] in {'analyst','viewer'}
    assert call(server,'/cases',cookie=cookie)[0]==200
    assert call(server,path,cookie=cookie)[0]==403
    assert call(server,path+'/'+str(role['id'])+'/access',
                dict(csrf=csrf_token,access='disable',confirm='yes'),cookie=cookie)[0]==403
    cases.set_pilot_member_access(tenant.token,role['id'],False)
    assert call(server,'/cases',cookie=cookie)[0]==403
    cases.set_pilot_member_access(tenant.token,role['id'],True)
    assert call(server,'/cases',cookie=cookie)[0]==403


def spending_reservations(tenant,case):
    service=ModelBudgetService(tenant.db.app)
    quote=service.quote(tenant.token,'openrouter','google/gemini-2.5-flash-lite','a'*64,100000,400000)
    job=service.begin(tenant.token,case['id'],uuid4())
    rows=[service.reserve(tenant.token,job['id'],uuid4(),quote['id'],'b'*64) for _ in range(2)]
    service.claim(tenant.token,rows[0]['id'])
    return service,job,rows


def test_spending_explains_actual_local_reservation_states(tenant,case,server):
    budget,job,rows=spending_reservations(tenant,case)
    cookie,_,_=connect(server)
    code,html,_=call(server,'/spending',cookie=cookie)
    assert code==200 and 'Unresolved reservations: 2 of 2' in html
    assert 'Reserved; dispatch not claimed' in html and 'Dispatch claimed; charge unconfirmed' in html
    assert 'Check chat readiness' in html and 'href="/providers"' in html
    assert 'href="/cases/'+str(case['id'])+'"' in html and '$0.001400' in html
    assert all(str(row['id']) in html for row in rows)
    assert 'b'*64 not in html and tenant.token not in html
    assert budget.status(tenant.token)['usage']['held_slots']==2
    budget.stop(tenant.token,job['id'])
    code,html,_=call(server,'/spending',cookie=cookie)
    assert code==200 and 'Unresolved reservations: 1 of 2' in html
    assert str(rows[0]['id']) in html and str(rows[1]['id']) not in html


@pytest.mark.parametrize('boot',['analyst','viewer'],indirect=True)
def test_spending_details_never_expose_reservation_ids_to_non_admins(tenant,case,server):
    _,job,rows=spending_reservations(tenant,case)
    cookie,_,_=connect(server)
    code,html,_=call(server,'/spending',cookie=cookie)
    assert code==200 and 'Unresolved reservations: 2 of 2' in html
    assert 'Ask your owner or administrator to inspect' in html
    assert all(str(row['id']) not in html for row in rows)
    assert str(job['id']) not in html and 'href="/providers"' not in html


def test_cross_case_comparison_is_exact_scoped_and_content_private(tenant,cases,case,evidence,server):
    from hashlib import sha256
    from testing.gabriel_identity.test_cases_integration import intake,row_and_file
    cookie,csrf_token,_=connect(server)
    case_path='/cases/'+str(case['id'])
    path=case_path+'/compare-evidence'
    assert 'Compare evidence across cases' in call(server,case_path,cookie=cookie)[1]
    assert call(server,path,cookie=cookie)[0]==200
    other=cases.create_case(tenant.token,'Other generated case')
    equal=intake(tenant,cases,other)
    different=cases.acquire(tenant.token,other['id'],uuid4(),'Different generated text','comparison fixture',approved=True)
    org,_=provision_organization(tenant.db.owner,'Different tenant fixture','other-owner',tenant.password)
    foreign_token=cases.login(org,'other-owner',tenant.password).token
    foreign=cases.create_case(foreign_token,'Foreign case must not be disclosed')
    form=dict(csrf=csrf_token,local_evidence=str(evidence['id']),other_case=str(other['id']),
              other_evidence=str(equal['id']),confirm='yes')
    assert call(server,path,form,cookie=None)[0]==403
    assert call(server,path,dict(form,csrf='bad'),cookie=cookie)[0]==403
    assert call(server,path,dict(form,confirm=''),cookie=cookie)[0]==403
    assert call(server,path,dict(form,other_case=str(case['id'])),cookie=cookie)[0]==403
    assert call(server,path,dict(form,other_evidence=str(evidence['id'])),cookie=cookie)[0]==403
    assert call(server,path,dict(form,other_case=str(foreign['id'])),cookie=cookie)[0]==403
    assert call(server,path,dict(form,local_evidence=str(equal['id']),other_evidence=str(different['id'])),cookie=cookie)[0]==403
    code,html,headers=call(server,path,form,cookie=cookie)
    assert code==200 and headers['Cache-Control']=='no-store'
    assert 'Verified match of stored bytes; incident relationship unverified' in html
    assert 'No relationship was saved' in html and 'not independent corroboration' in html
    assert 'href="'+case_path+'/evidence/'+str(evidence['id'])+'"' in html
    assert 'href="/cases/'+str(other['id'])+'/evidence/'+str(equal['id'])+'"' in html
    assert CONTENT not in html and sha256(CONTENT.encode()).hexdigest() not in html
    assert cases.custody(tenant.token,evidence['id'])[-1]['event']=='accessed'
    code,html,_=call(server,path,dict(form,other_evidence=str(different['id'])),cookie=cookie)
    assert code==200 and 'No byte match; incident relationship not assessed' in html
    assert 'Different generated text' not in html
    _,object_file=row_and_file(tenant,cases,equal)
    object_file.unlink()
    code,html,_=call(server,path,form,cookie=cookie)
    assert code==200 and 'Could not verify both stored records; no comparison result' in html


@pytest.mark.parametrize('boot',['viewer'],indirect=True)
def test_viewer_cannot_compare_evidence(tenant,case,server):
    cookie,csrf_token,_=connect(server)
    path='/cases/'+str(case['id'])
    assert 'Compare evidence across cases' not in call(server,path,cookie=cookie)[1]
    assert call(server,path+'/compare-evidence',cookie=cookie)[0]==403
    assert call(server,path+'/compare-evidence',dict(csrf=csrf_token,confirm='yes',
        local_evidence=str(uuid4()),other_case=str(uuid4()),other_evidence=str(uuid4())),cookie=cookie)[0]==403


def test_review_inbox_records_exact_local_decisions_without_executing(tenant,cases,case,evidence,server):
    from gabriel.identity.actions import ActionService
    actions=ActionService(tenant.db.app,cases.store)
    actions.set_policy(tenant.token,distinct_approver=True)
    password=secrets.token_urlsafe(24)
    cases.create_member(tenant.token,'review-requester',password,'analyst')
    requester=cases.login(tenant.org,'review-requester',password).token
    cookie,csrf_token,_=connect(server)
    first=actions.propose_close(requester,case['id'],uuid4(),'Await exact review')
    actions.submit(requester,first['id'])
    path='/reviews/'+str(first['id'])
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Approve this proposal' in html and 'Reject this proposal' in html
    form=dict(csrf=csrf_token,digest=first['digest'],decision='approve',confirm='yes')
    assert call(server,path,dict(form,confirm=''),cookie=cookie)[0]==403
    assert call(server,path,dict(form,digest='f'*64),cookie=cookie)[0]==403
    assert call(server,path,dict(form,decision='execute'),cookie=cookie)[0]==403
    code,html,_=call(server,path,form,cookie=cookie)
    assert code==200 and 'Decision recorded: approved' in html and 'Approval expires' in html
    assert 'No case closure or external action was performed' in html
    assert call(server,path,form,cookie=cookie)[0]==403
    state=actions.get_action(tenant.token,first['id'])
    assert state['state']=='approved' and state['approval']['approved_by']==tenant.owner
    assert state['execution'] is None and cases.get_case(tenant.token,case['id'])['case']['state']=='open'
    second=actions.propose_close(requester,case['id'],uuid4(),'Reject the outdated proposal')
    actions.submit(requester,second['id'])
    path='/reviews/'+str(second['id'])
    cases.acquire(tenant.token,case['id'],uuid4(),'New generated evidence','later fixture',approved=True)
    form=dict(csrf=csrf_token,digest=second['digest'],decision='approve',confirm='yes')
    assert call(server,path,form,cookie=cookie)[0]==403
    code,html,_=call(server,path,dict(form,decision='reject'),cookie=cookie)
    assert code==200 and 'Decision recorded: rejected' in html
    state=actions.get_action(tenant.token,second['id'])
    assert state['state']=='rejected' and state['execution'] is None
    assert cases.get_case(tenant.token,case['id'])['case']['state']=='open'


@pytest.mark.parametrize('boot',['analyst'],indirect=True)
def test_analyst_may_read_own_local_review_but_cannot_decide(tenant,cases,case,evidence,server):
    from gabriel.identity.actions import ActionService
    # Use the exact account/session that the HTTPS workbench uses.
    token=read_document(server['directory']/'human.json',private=True)['token']
    actions=ActionService(tenant.db.app,cases.store)
    actions.set_policy(tenant.token,distinct_approver=False)
    item=actions.propose_close(token,case['id'],uuid4(),'Analyst may inspect my proposal')
    actions.submit(token,item['id'])
    cookie,csrf_token,_=connect(server)
    path='/reviews/'+str(item['id'])
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Analyst may inspect my proposal' in html
    assert item['digest'] not in html and 'Reject this proposal' not in html
    assert call(server,path,dict(csrf=csrf_token,digest=item['digest'],decision='reject',confirm='yes'),cookie=cookie)[0]==403
    assert actions.get_action(tenant.token,item['id'])['state']=='pending_approval'


def test_workbench_finds_lost_confirmation_without_resending_after_stop(tenant,cases,case,server,context,payload):
    from testing.gabriel_identity.test_browser_gateway_integration import ORIGIN,call as extension_call
    from testing.gabriel_identity.test_browser_observations_integration import CONTENT as OBSERVATION_TEXT

    cookie,csrf_token,_=connect(server)
    case_path='/cases/'+str(case['id'])
    path=case_path+'/connect-tab'
    code,html,_=call(server,path+'/start',
        dict(csrf=csrf_token,extension_id=ORIGIN.rsplit('/',1)[1]),cookie=cookie)
    assert code==200
    ticket=re.search(r'<code>(gbc1_[A-Za-z0-9_-]{43})</code>',html)[1]
    claim=dict(ticket=ticket,context=context)
    assert extension_call(server,'workbench-offer',claim)[0]==200
    assert call(server,path+'/approve',dict(csrf=csrf_token,observe='yes'),cookie=cookie)[0]==303
    code,answer,_=extension_call(server,'claim',claim)
    assert code==200
    peer=answer['result']['token']
    assert 'No confirmed capture is saved for this case' in call(server,path,cookie=cookie)[1]

    # Simulate loss of the application acknowledgement after commit. The client deliberately
    # discards the body and never reads the observation or evidence ID from this response.
    code,body,_=extension_call(server,'observe',payload,peer,discard_response=True)
    assert code==200 and body is None
    assert call(server,path+'/stop',dict(csrf=csrf_token),cookie=cookie)[0]==303

    # Refresh alone must find the durable record, without resending the original observation.
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Last confirmed capture in this case' in html
    found=re.findall(r'href="('+case_path+r'/evidence/[a-f0-9-]{36})">Inspect saved capture evidence and custody',html)
    assert len(found)==1
    assert OBSERVATION_TEXT not in html and peer not in html and ticket not in html
    assert call(server,found[0],cookie=cookie)[0]==200
    records=cases.case_report(tenant.token,case['id'])['snapshot']['browser_observations']
    assert len(records)==1 and records[0]['state']=='captured'
    assert found[0].endswith('/'+records[0]['evidence_id'])
    assert extension_call(server,'observe',payload,peer)[0]==403
    assert cases.case_report(tenant.token,case['id'])['snapshot']['browser_observations']==records


def test_workbench_stop_during_interrupted_tls_upload_requires_new_pairing(tenant,cases,case,server,context,payload):
    """Drop a real loopback TLS upload while the operator revokes its pairing."""
    from testing.gabriel_identity.test_browser_gateway_integration import ORIGIN,call as extension_call

    cookie,csrf_token,_=connect(server)
    path='/cases/'+str(case['id'])+'/connect-tab'

    def offer():
        code,html,_=call(server,path+'/start',
            dict(csrf=csrf_token,extension_id=ORIGIN.rsplit('/',1)[1]),cookie=cookie)
        assert code==200
        ticket=re.search(r'<code>(gbc1_[A-Za-z0-9_-]{43})</code>',html)[1]
        request=dict(ticket=ticket,context=context)
        assert extension_call(server,'workbench-offer',request)[0]==200
        return request

    original=offer()
    assert call(server,path+'/approve',dict(csrf=csrf_token,observe='yes'),cookie=cookie)[0]==303
    code,answer,_=extension_call(server,'claim',original)
    assert code==200
    peer=answer['result']['token']
    body=json.dumps(payload).encode()
    tls=ssl.create_default_context(cafile=str(server['tls']['ca.pem']))
    with socket.create_connection(('127.0.0.1',server['port']),timeout=8) as wire:
        with tls.wrap_socket(wire,server_hostname='localhost') as upload:
            head=('POST /v1/browser/observe HTTP/1.1\r\n'
                f'Host: localhost:{server["port"]}\r\nOrigin: {ORIGIN}\r\n'
                f'Authorization: Bearer {peer}\r\nContent-Type: application/json\r\n'
                f'Content-Length: {len(body)}\r\nConnection: close\r\n\r\n')
            upload.sendall(head.encode('ascii')+body[:-8])
            upload.settimeout(0.2)
            with pytest.raises(TimeoutError):
                upload.recv(1)
            # This separate operator request must not wait for the upload to finish.
            assert call(server,path+'/stop',dict(csrf=csrf_token),cookie=cookie)[0]==303
            upload.shutdown(socket.SHUT_RDWR)
    assert extension_call(server,'observe',payload,peer)[0]==403
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'No confirmed capture is saved for this case' in html
    assert cases.case_report(tenant.token,case['id'])['snapshot']['browser_observations']==[]

    # A fresh claim must not inherit approval from the cancelled session.
    replacement=offer()
    assert replacement['ticket']!=original['ticket']
    assert extension_call(server,'claim',replacement)[0]==403
    assert call(server,path+'/approve',dict(csrf=csrf_token,observe='yes'),cookie=cookie)[0]==303
    code,answer,_=extension_call(server,'claim',replacement)
    assert code==200
    fresh=answer['result']['token']
    assert fresh!=peer
    code,answer,_=extension_call(server,'observe',payload,fresh)
    assert code==200
    receipt=answer['result']['evidence_id']
    assert call(server,path+'/stop',dict(csrf=csrf_token),cookie=cookie)[0]==303
    assert extension_call(server,'observe',payload,fresh)[0]==403
    records=cases.case_report(tenant.token,case['id'])['snapshot']['browser_observations']
    assert len(records)==1 and records[0]['state']=='captured' and records[0]['evidence_id']==receipt


def test_console_compatibility_reports_only_exact_historical_lab_evidence(tenant,server):
    from gabriel.identity.console_compatibility import ADMITTED_ADAPTERS,LAB_RUN,LAB_SOURCE
    cookie,csrf_token,_=connect(server)
    code,html,_=call(server,'/sources',cookie=cookie)
    assert code==200 and 'href="/console-compatibility"' in html
    path='/console-compatibility'
    assert call(server,path)[0]==403
    assert call(server,path,dict(csrf=csrf_token),cookie=cookie)[0]==403
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and not ADMITTED_ADAPTERS
    assert 'No production console adapter is admitted' in html
    assert all(value in html for value in ('Wazuh','v4.14.9','DFIR-IRIS','v2.4.24',LAB_SOURCE,str(LAB_RUN)))
    assert 'Unlisted consoles and pages are unverified' in html and 'rollback and retest plan' in html
    assert html.count('Lab example only; not admitted')==2


def triage_fields(token,evidence,**changes):
    return dict(dict(csrf=token,revision='0',evidence_id=str(evidence['id']),priority='urgent',
                     exposure='limited',confidence='low',rationale='Generated analyst rationale'),**changes)


def test_workbench_records_separate_case_triage_with_bound_evidence(tenant,cases,case,evidence,server):
    from testing.gabriel_identity.test_cases_integration import intake
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/triage'
    other=cases.create_case(tenant.token,'Other generated case for evidence scope')
    foreign_to_case=intake(tenant,cases,other)
    fields=triage_fields(token,evidence)
    assert 'No triage assessment recorded' in call(server,path,cookie=cookie)[1]
    assert call(server,path,dict(fields,csrf='wrong'),cookie=cookie)[0]==403
    assert call(server,path,dict(fields,evidence_id=str(foreign_to_case['id'])),cookie=cookie)[0]==403
    assert call(server,path,dict(fields,priority='unbounded'),cookie=cookie)[0]==403
    code,_,headers=call(server,path,fields,cookie=cookie)
    assert code==303 and headers['Location']==path
    assert call(server,path,fields,cookie=cookie)[0]==403
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Revision 1' in html and 'Generated analyst rationale' in html and CONTENT not in html
    ops=call(server,'/operations',cookie=cookie)[1]
    assert '>Urgent</a></td><td>Limited</td><td>Low</td>' in ops
    assert ops.index(case['title'])<ops.index(other['title'])
    assert call(server,path,dict(fields,revision='1',priority='routine',confidence='unknown'),cookie=cookie)[0]==303
    assert '>Routine</a></td><td>Limited</td><td>Unknown</td>' in call(server,'/operations',cookie=cookie)[1]
    with owner_connection(tenant.db) as conn:
        rows=conn.execute('''SELECT revision,priority FROM gabriel_identity.case_triage
            WHERE organization_id=%s AND case_id=%s ORDER BY revision''',(tenant.org,case['id'])).fetchall()
    assert [(r['revision'],r['priority']) for r in rows]==[(1,'urgent'),(2,'routine')]


@pytest.mark.parametrize('boot',['analyst','viewer'],indirect=True)
def test_case_triage_writer_requires_current_assignment_and_role(tenant,cases,case,evidence,server,request):
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/triage'
    fields=triage_fields(token,evidence)
    assert call(server,path,fields,cookie=cookie)[0]==403
    if request.node.callspec.params['boot']=='viewer':
        assert call(server,path,cookie=cookie)[0]==403
    else:
        analyst=next(row for row in cases.list_members(tenant.token) if row['username']=='workbench-viewer')
        cases.assign_case(tenant.token,case['id'],uuid4(),analyst['id'])
        assert call(server,path,fields,cookie=cookie)[0]==303
        cases.assign_case(tenant.token,case['id'],uuid4(),None)
        assert call(server,path,dict(fields,revision='1'),cookie=cookie)[0]==403


def test_local_review_named_assignment_is_exact_and_can_be_reassigned(tenant,cases,case,evidence,server):
    from gabriel.identity.actions import ActionService
    from gabriel.identity.service import AccessDenied
    actions=ActionService(tenant.db.app,cases.store)
    actions.set_policy(tenant.token,distinct_approver=True)
    password=secrets.token_urlsafe(24)
    reviewer=cases.create_member(tenant.token,'reviewer-admin',password,'admin')
    analyst=cases.create_member(tenant.token,'case-requester',password,'analyst')
    requester=cases.login(tenant.org,'case-requester',password).token
    item=actions.propose_close(requester,case['id'],uuid4(),'Route this pending human review')
    actions.submit(requester,item['id'])
    cookie,csrf_token,_=connect(server)
    base='/reviews/'+str(item['id'])
    route=dict(csrf=csrf_token,digest=item['digest'],revision='0',reviewer_id=str(reviewer))
    assert call(server,base+'/assign',dict(route,reviewer_id=str(analyst)),cookie=cookie)[0]==403
    assert call(server,base+'/assign',dict(route,digest='f'*64),cookie=cookie)[0]==403
    assert call(server,base+'/assign',route,cookie=cookie)[0]==303
    assert call(server,base+'/assign',route,cookie=cookie)[0]==403
    code,html,_=call(server,base,cookie=cookie)
    assert code==200 and 'reviewer-admin' in html and 'Approve this proposal' not in html
    decision=dict(csrf=csrf_token,digest=item['digest'],decision='approve',confirm='yes')
    assert call(server,base,decision,cookie=cookie)[0]==403
    with pytest.raises(AccessDenied,match='assigned_reviewer_required'):
        actions.end(tenant.token,item['id'],'rejected')
    cases.set_membership(tenant.token,reviewer,'analyst',True)
    assert 'Assigned reviewer unavailable' in call(server,base,cookie=cookie)[1]
    assert call(server,base+'/assign',dict(route,revision='1',reviewer_id=str(tenant.owner)),cookie=cookie)[0]==303
    assert call(server,base,decision,cookie=cookie)[0]==200
    assert actions.get_action(tenant.token,item['id'])['execution'] is None
    assert cases.get_case(tenant.token,case['id'])['case']['state']=='open'
    with owner_connection(tenant.db) as conn:
        rows=conn.execute('''SELECT revision,reviewer_id FROM gabriel_identity.action_review_assignments
            WHERE organization_id=%s AND request_id=%s ORDER BY revision''',(tenant.org,item['id'])).fetchall()
    assert [(r['revision'],r['reviewer_id']) for r in rows]==[(1,reviewer),(2,tenant.owner)]


def test_candidate_case_link_is_scoped_reversible_and_never_asserts_match(tenant,cases,case,evidence,server):
    from testing.gabriel_identity.test_cases_integration import intake
    cookie,token,_=connect(server)
    other=cases.create_case(tenant.token,'Generated candidate comparison case')
    linked=intake(tenant,cases,other)
    base='/cases/'+str(case['id'])
    path=base+'/case-associations'
    assert path in call(server,base+'/compare-evidence',cookie=cookie)[1]
    form=dict(csrf=token,other_case=str(other['id']),local_evidence=str(evidence['id']),
        other_evidence=str(linked['id']),state='candidate',revision='0',rationale='Generated candidate only',review_confidence='low')
    assert call(server,path,dict(form,state='verified'),cookie=cookie)[0]==403
    assert call(server,path,dict(form,review_confidence='verified'),cookie=cookie)[0]==403
    assert call(server,path,dict(form,csrf='invalid'),cookie=cookie)[0]==403
    assert call(server,path,dict(form,other_case=str(uuid4())),cookie=cookie)[0]==403
    assert call(server,path,dict(form,other_evidence=str(evidence['id'])),cookie=cookie)[0]==403
    assert call(server,path,form,cookie=cookie)[0]==303
    assert call(server,path,form,cookie=cookie)[0]==403
    reverse='/cases/'+str(other['id'])+'/case-associations'
    code,html,_=call(server,reverse,cookie=cookie)
    assert code==200 and 'Candidate link; unverified' in html and 'Generated candidate only' in html
    assert CONTENT not in html and 'Revision 1' in html and 'Reviewer confidence: Low' in html
    assert base+'/evidence/'+str(evidence['id']) in html
    reverse_form=dict(form,other_case=str(case['id']),local_evidence=str(linked['id']),other_evidence=str(evidence['id']))
    assert call(server,reverse,dict(reverse_form,revision='1',review_confidence='high',rationale='Generated reconsideration'),cookie=cookie)[0]==303
    revised=call(server,path,cookie=cookie)[1]
    assert 'Reviewer confidence: High' in revised and 'Candidate link; unverified' in revised
    withdrawal=dict(reverse_form,revision='2',state='withdrawn',rationale='Generated correction')
    assert call(server,reverse,withdrawal,cookie=cookie)[0]==403
    assert call(server,reverse,dict(withdrawal,review_confidence='unassessed'),cookie=cookie)[0]==303
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Withdrawn; no active candidate link' in html and 'Revision 3' in html
    assert 'Candidate link; unverified' not in html and 'Reviewer confidence:' not in html and 'Generated correction' in html
    with owner_connection(tenant.db) as conn:
        rows=conn.execute('''SELECT revision,state,review_confidence FROM gabriel_identity.case_associations
            WHERE organization_id=%s ORDER BY revision''',(tenant.org,)).fetchall()
    assert [(r['revision'],r['state'],r['review_confidence']) for r in rows]==[(1,'candidate','low'),(2,'candidate','high'),(3,'withdrawn','unassessed')]


@pytest.mark.parametrize('boot',['analyst','viewer'],indirect=True)
def test_candidate_associations_are_not_disclosed_to_non_admins(case,server):
    cookie,csrf_token,_=connect(server)
    path='/cases/'+str(case['id'])+'/case-associations'
    assert call(server,path,cookie=cookie)[0]==403
    assert call(server,path,dict(csrf=csrf_token,other_case=str(uuid4()),local_evidence=str(uuid4()),
        other_evidence=str(uuid4()),state='candidate',revision='0',rationale='Denied',review_confidence='unassessed'),cookie=cookie)[0]==403


def test_case_governance_uses_real_policy_and_hold_records_without_disclosing_reasons(tenant,cases,case,evidence,server):
    from gabriel.identity.retention import RetentionService
    retention=RetentionService(tenant.db.app,cases.store)
    cookie,token,_=connect(server)
    base='/cases/'+str(case['id'])
    path=base+'/governance'
    assert path in call(server,base,cookie=cookie)[1]
    assert call(server,path)[0]==403
    assert call(server,path,dict(csrf=token),cookie=cookie)[0]==403
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'No retention policy configured' in html and 'No holds recorded for this case' in html
    retention.set_retention(tenant.token,30)
    retention.set_retention(tenant.token,10)
    hold=retention.place_hold(tenant.token,case['id'],'Private generated reason must not render')
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Configured: 10 days' in html and 'Historical floor: 30 days' in html
    assert 'Active holds: 1' in html and str(hold['id']) in html
    assert 'Private generated reason' not in html and hold['digest'] not in html and CONTENT not in html
    other=cases.create_case(tenant.token,'Unaffected retention case')
    code,html,_=call(server,'/cases/'+str(other['id'])+'/governance',cookie=cookie)
    assert code==200 and 'Active holds: 0' in html and str(hold['id']) not in html


def test_workbench_places_and_releases_legal_hold_with_distinct_admin(tenant,cases,case,evidence,server):
    from gabriel.identity.retention import RetentionService
    retention=RetentionService(tenant.db.app,cases.store)
    cookie,token,_=connect(server)
    path='/cases/'+str(case['id'])+'/governance'
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Place legal hold' in html
    fields=dict(csrf=token,hold_reason='Generated litigation preservation notice',confirm='yes')
    assert call(server,path+'/hold/place',dict(fields,confirm='no'),cookie=cookie)[0]==403
    assert call(server,path+'/hold/place',dict(fields,hold_reason=''),cookie=cookie)[0]==403
    assert call(server,path+'/hold/place',fields,cookie=cookie)[0]==303
    governance=retention.governance(tenant.token,case['id'])
    assert len(governance['holds'])==1 and governance['holds'][0]['state']=='active'
    hold=governance['holds'][0]
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Active holds: 1' in html and str(hold['id']) in html
    assert 'Generated litigation preservation notice' not in html and 'Release hold' not in html
    release=dict(csrf=token,digest=hold['digest'],release_reason='Owner must not self-release',confirm='yes')
    assert call(server,path+'/hold/'+str(hold['id'])+'/release',release,cookie=cookie)[0]==403
    password=secrets.token_urlsafe(24)
    cases.create_member(tenant.token,'hold-release-admin',password,'admin')
    code,login_html,_=call(server,'/login')
    assert code==200
    code,_,headers=call(server,'/login',dict(csrf=csrf(login_html),organization_id=str(tenant.org),
        username='hold-release-admin',password=password))
    assert code==303
    admin_cookie=headers['Set-Cookie'].split(';',1)[0]
    code,html,_=call(server,path,cookie=admin_cookie)
    assert code==200 and 'Release hold '+str(hold['id']) in html
    digest=re.search(r'name="digest" value="([a-f0-9]{64})"',html)[1]
    assert digest==hold['digest']
    code,html,_=call(server,path,cookie=admin_cookie)
    admin_token=csrf(html)
    release=dict(csrf=admin_token,digest=digest,release_reason='Generated independent release review',confirm='yes')
    assert call(server,path+'/hold/'+str(hold['id'])+'/release',dict(release,digest='0'*64),cookie=admin_cookie)[0]==403
    assert call(server,path+'/hold/'+str(hold['id'])+'/release',dict(release,confirm='no'),cookie=admin_cookie)[0]==403
    assert call(server,path+'/hold/'+str(hold['id'])+'/release',release,cookie=admin_cookie)[0]==303
    assert retention.governance(tenant.token,case['id'])['holds'][0]['state']=='released'
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Active holds: 0' in html and 'Released' in html
    assert 'Generated independent release review' not in html


@pytest.mark.parametrize('boot',['analyst','viewer'],indirect=True)
def test_case_governance_requires_current_privileged_role(case,server):
    cookie,token,_=connect(server)
    base='/cases/'+str(case['id'])
    assert '/governance' not in call(server,base,cookie=cookie)[1]
    assert call(server,base+'/governance',cookie=cookie)[0]==403


def test_case_governance_and_evidence_view_follow_disposition_and_deny_reappearing_ciphertext(tenant,retention,aged,server):
    from gabriel.identity.evidence_store import EvidenceError
    from gabriel.identity.service import AccessDenied

    cookie,token,_=connect(server)
    case_id=aged.case['id']
    evidence_id=aged.evidence['id']
    governance=f'/cases/{case_id}/governance'
    metadata=f'/cases/{case_id}/evidence/{evidence_id}'
    fields=dict(csrf=token)
    hold=retention.place_hold(tenant.token,case_id,'Generated fixture private hold reason')
    assert 'Active holds: 1' in call(server,governance,cookie=cookie)[1]
    with pytest.raises(AccessDenied,match='evidence_on_legal_hold'):
        retention.propose_purge(tenant.token,evidence_id,uuid4(),'Blocked through the active hold')
    retention.release_hold(aged.token,hold['id'],hold['digest'],'Generated fixture private release reason')
    request=retention.propose_purge(tenant.token,evidence_id,uuid4(),'Generated fixture private disposition reason')
    retention.approve_purge(aged.token,request['id'],request['digest'])
    attempt=retention.prepare_purge(tenant.token,request['id'])
    ciphertext=aged.path.read_bytes()
    code,html,_=call(server,governance,cookie=cookie)
    assert code==200 and 'Active holds: 0' in html and 'Released' in html
    assert 'Prepared; removal not confirmed' in html and 'Primary disposition recorded' not in html
    assert metadata in html and request['digest'] not in html and 'Generated fixture private' not in html
    code,html,_=call(server,metadata+'/content',fields,cookie=cookie)
    assert code==409 and 'pending disposition' in html and CONTENT not in html
    assert retention.execute_purge(tenant.token,attempt['id'])['outcome']=='removed' and not aged.path.exists()
    code,html,_=call(server,governance,cookie=cookie)
    assert code==200 and 'Primary disposition recorded' in html and 'removed' in html
    assert 'does not prove other copies were removed' in html
    code,html,_=call(server,metadata,cookie=cookie)
    assert code==200 and 'Storage: purged' in html and 'Custody event' in html and 'View evidence content' not in html
    assert call(server,metadata+'/content',cookie=cookie)[0]==403
    code,html,_=call(server,metadata+'/content',fields,cookie=cookie)
    assert code==410 and 'recorded disposition' in html and CONTENT not in html
    # Reintroduce only the encrypted bytes of this generated fixture, not an actual backup.
    # The database tombstone must still prevent content access and flag the inconsistent store.
    aged.path.write_bytes(ciphertext)
    aged.path.chmod(0o600)
    with pytest.raises(EvidenceError,match='purged_content_reappeared'):
        retention.reconcile_purge(tenant.token,attempt['id'])
    code,html,_=call(server,metadata+'/content',fields,cookie=cookie)
    assert code==410 and CONTENT not in html


def test_workbench_purge_workflow_cancels_approves_prepares_executes_and_reconciles(tenant,cases,retention,aged,server):
    cookie,token,_=connect(server)
    case_id=str(aged.case['id'])
    evidence_id=str(aged.evidence['id'])
    evidence_path='/cases/'+case_id+'/evidence/'+evidence_id
    code,html,_=call(server,evidence_path,cookie=cookie)
    assert code==200 and 'Propose primary-object purge' in html
    proposal=dict(csrf=token,request_id=str(uuid4()),reason='Generated approved retention disposal',confirm='yes')
    wrong_case=cases.create_case(tenant.token,'Generated wrong purge case scope')
    wrong_path='/cases/'+str(wrong_case['id'])+'/evidence/'+evidence_id
    assert call(server,wrong_path+'/purge/propose',proposal,cookie=cookie)[0]==403
    with owner_connection(tenant.db) as conn:
        count=conn.execute('SELECT count(*) AS n FROM gabriel_identity.purge_requests WHERE organization_id=%s AND evidence_id=%s',(tenant.org,aged.evidence['id'])).fetchone()['n']
    assert count==0
    assert call(server,evidence_path+'/purge/propose',dict(proposal,confirm='no'),cookie=cookie)[0]==403
    assert call(server,evidence_path+'/purge/propose',dict(proposal,reason=''),cookie=cookie)[0]==403
    code,_,headers=call(server,evidence_path+'/purge/propose',proposal,cookie=cookie)
    assert code==303 and headers['Location'].startswith(evidence_path+'/purge/')
    cancelled_path=headers['Location']
    assert call(server,evidence_path+'/purge/propose',proposal,cookie=cookie)[2]['Location']==cancelled_path
    assert call(server,evidence_path+'/purge/propose',dict(proposal,reason='Changed rationale'),cookie=cookie)[0]==403
    code,html,_=call(server,cancelled_path,cookie=cookie)
    digest=re.search(r'name="digest" value="([a-f0-9]{64})"',html)[1]
    cancel=dict(csrf=token,digest=digest,confirm='yes')
    assert call(server,cancelled_path+'/cancel',dict(cancel,digest='0'*64),cookie=cookie)[0]==403
    assert call(server,cancelled_path+'/cancel',cancel,cookie=cookie)[0]==303
    cancelled_id=cancelled_path.rsplit('/',1)[1]
    assert retention.get_purge(tenant.token,cancelled_id)['state']=='cancelled'

    proposal=dict(csrf=token,request_id=str(uuid4()),reason='Generated approved retention disposal',confirm='yes')
    code,_,headers=call(server,evidence_path+'/purge/propose',proposal,cookie=cookie)
    detail_path=headers['Location']
    request_id=detail_path.rsplit('/',1)[1]
    code,html,_=call(server,detail_path,cookie=cookie)
    assert code==200 and 'Generated approved retention disposal' in html
    assert 'Approve this exact purge request' not in html and 'Prepare the deletion attempt' not in html
    digest=re.search(r'name="digest" value="([a-f0-9]{64})"',html)[1]
    approve_denied=dict(csrf=token,digest=digest,confirm='yes')
    assert call(server,detail_path+'/approve',approve_denied,cookie=cookie)[0]==403

    password=secrets.token_urlsafe(24)
    cases.create_member(tenant.token,'purge-approval-admin',password,'admin')
    viewer_password=secrets.token_urlsafe(24)
    cases.create_member(tenant.token,'purge-metadata-viewer',viewer_password,'viewer')
    def sign_in(username,password):
        code,login_html,_=call(server,'/login')
        assert code==200
        code,_,headers=call(server,'/login',dict(csrf=csrf(login_html),organization_id=str(tenant.org),username=username,password=password))
        assert code==303
        return headers['Set-Cookie'].split(';',1)[0]
    admin_cookie=sign_in('purge-approval-admin',password)
    viewer_cookie=sign_in('purge-metadata-viewer',viewer_password)
    assert call(server,detail_path,cookie=viewer_cookie)[0]==403
    code,viewer_cases,_=call(server,'/cases',cookie=viewer_cookie)
    assert code==200
    assert call(server,detail_path+'/approve',dict(approve_denied,csrf=csrf(viewer_cases)),cookie=viewer_cookie)[0]==403

    code,html,_=call(server,detail_path,cookie=admin_cookie)
    assert code==200 and 'Approve this exact purge request' in html
    admin_token=csrf(html)
    approve=dict(csrf=admin_token,digest=digest,confirm='yes')
    assert call(server,detail_path+'/approve',dict(approve,digest='f'*64),cookie=admin_cookie)[0]==403
    assert call(server,detail_path+'/approve',approve,cookie=admin_cookie)[0]==303
    assert retention.get_purge(tenant.token,request_id)['state']=='approved'
    assert aged.path.exists()
    code,html,_=call(server,detail_path,cookie=cookie)
    assert 'Prepare the deletion attempt' in html
    prepare=dict(csrf=token,digest=digest,confirm='yes')
    assert call(server,detail_path+'/prepare',dict(prepare,confirm='no'),cookie=cookie)[0]==403
    assert call(server,detail_path+'/prepare',prepare,cookie=cookie)[0]==303
    request=retention.get_purge(tenant.token,request_id)
    attempt_id=str(request['attempt']['id'])
    assert call(server,evidence_path+'/content',dict(csrf=token),cookie=cookie)[0]==409
    code,html,_=call(server,detail_path,cookie=cookie)
    assert 'Delete the encrypted primary object' in html and 'Confirm the object is absent' in html
    execute_path=detail_path+'/attempt/'+attempt_id+'/execute'
    execute=dict(csrf=token,digest=digest,confirm='yes')
    assert call(server,execute_path,dict(execute,digest='0'*64),cookie=cookie)[0]==403
    assert call(server,execute_path,execute,cookie=cookie)[0]==303
    assert not aged.path.exists()
    assert retention.get_purge(tenant.token,request_id)['state']=='completed'
    assert call(server,execute_path,execute,cookie=cookie)[0]==403
    reconcile=dict(csrf=token,digest=digest,confirm='yes')
    assert call(server,detail_path+'/attempt/'+attempt_id+'/reconcile',reconcile,cookie=cookie)[0]==303
    assert retention.get_purge(tenant.token,request_id)['attempt']['outcome']=='removed'
    code,html,_=call(server,'/cases/'+case_id+'/governance',cookie=cookie)
    assert code==200 and detail_path in html and 'Primary disposition recorded' in html
    assert 'Generated approved retention disposal' not in html
    assert call(server,evidence_path+'/content',dict(csrf=token),cookie=cookie)[0]==410


def test_workbench_purge_abort_requires_exact_consent_and_preserves_verified_content(tenant,retention,aged,server):
    cookie,token,_=connect(server)
    evidence_path='/cases/'+str(aged.case['id'])+'/evidence/'+str(aged.evidence['id'])
    request=retention.propose_purge(tenant.token,aged.evidence['id'],uuid4(),'Generated abort review')
    retention.approve_purge(aged.token,request['id'],request['digest'])
    attempt=retention.prepare_purge(tenant.token,request['id'])
    detail_path=evidence_path+'/purge/'+str(request['id'])
    fields=dict(csrf=token,digest=request['digest'],confirm='yes')
    assert call(server,detail_path+'/attempt/'+str(attempt['id'])+'/abort',dict(fields,digest='0'*64),cookie=cookie)[0]==403
    assert call(server,detail_path+'/attempt/'+str(attempt['id'])+'/abort',dict(fields,confirm='no'),cookie=cookie)[0]==403
    assert call(server,detail_path+'/attempt/'+str(attempt['id'])+'/abort',fields,cookie=cookie)[0]==303
    saved=retention.get_purge(tenant.token,request['id'])
    assert saved['state']=='cancelled' and saved['attempt']['state']=='aborted' and aged.path.exists()
    assert call(server,evidence_path+'/content',dict(csrf=token),cookie=cookie)[0]==200


def test_workbench_purge_reconcile_records_only_confirmed_absence(tenant,retention,aged,server):
    cookie,token,_=connect(server)
    evidence_path='/cases/'+str(aged.case['id'])+'/evidence/'+str(aged.evidence['id'])
    request=retention.propose_purge(tenant.token,aged.evidence['id'],uuid4(),'Generated reconciliation review')
    retention.approve_purge(aged.token,request['id'],request['digest'])
    attempt=retention.prepare_purge(tenant.token,request['id'])
    detail_path=evidence_path+'/purge/'+str(request['id'])
    fields=dict(csrf=token,digest=request['digest'],confirm='yes')
    assert call(server,detail_path+'/attempt/'+str(attempt['id'])+'/reconcile',fields,cookie=cookie)[0]==403
    aged.path.unlink()
    assert call(server,detail_path+'/attempt/'+str(attempt['id'])+'/reconcile',fields,cookie=cookie)[0]==303
    saved=retention.get_purge(tenant.token,request['id'])
    assert saved['state']=='completed' and saved['attempt']['outcome']=='absence_confirmed'
    assert call(server,evidence_path+'/content',dict(csrf=token),cookie=cookie)[0]==410


def test_local_review_inbox_surfaces_time_and_reviewer_availability_without_mutation(tenant,cases,case,evidence,server):
    from gabriel.identity.actions import ActionService
    from testing.gabriel_identity.test_cases_integration import intake
    actions=ActionService(tenant.db.app,cases.store)
    actions.set_policy(tenant.token,distinct_approver=True)
    password=secrets.token_urlsafe(24)
    reviewer=cases.create_member(tenant.token,'deadline-reviewer',password,'admin')
    other=cases.create_case(tenant.token,'Generated review without short deadline')
    intake(tenant,cases,other)
    soon=actions.propose_close(tenant.token,case['id'],uuid4(),'Time-sensitive generated local review',ttl=240)
    normal=actions.propose_close(tenant.token,other['id'],uuid4(),'Routine generated local review',ttl=900)
    for item in (soon,normal):
        actions.submit(tenant.token,item['id'])
    actions.assign_local_reviewer(tenant.token,normal['id'],normal['digest'],0,reviewer)
    cookie,_,_=connect(server)
    def read():
        code,html,_=call(server,'/reviews',cookie=cookie)
        assert code==200
        return html
    initial=read()
    assert initial.index(str(soon['id']))<initial.index(str(normal['id']))
    assert 'Expires within five minutes' in initial and 'Assigned reviewer unavailable' not in initial
    assert soon['digest'] not in initial and normal['digest'] not in initial and 'deadline-reviewer' not in initial
    with owner_connection(tenant.db) as db:
        db.execute('UPDATE gabriel_identity.memberships SET active=FALSE WHERE organization_id=%s AND user_id=%s',
            (tenant.org,reviewer))
    updated=read()
    assert 'Assigned reviewer unavailable' in updated and 'Expires within five minutes' in updated
    assert updated.index(str(normal['id']))<updated.index(str(soon['id']))
    for item in (soon,normal):
        saved=actions.get_action(tenant.token,item['id'])
        assert saved['state']=='pending_approval' and saved['execution'] is None


def test_owner_sets_audited_org_retention_policy_from_governance(tenant,retention,server):
    cookie,token,_=connect(server)
    code,html,_=call(server,'/data-governance',cookie=cookie)
    assert code==200 and 'No retention policy configured' in html
    assert 'Set organization retention policy' in html
    code,_,headers=call(server,'/data-governance/retention',dict(csrf=token,days='30'),cookie=cookie)
    assert code==303 and headers['Location']=='/data-governance'
    policy=retention.get_retention(tenant.token)
    assert policy['revision']==1 and policy['days']==30 and policy['floor_days']==30


def test_owner_sets_revision_bound_local_approval_policy_from_governance(tenant,cases,server):
    from gabriel.identity.actions import ActionService
    actions=ActionService(tenant.db.app,cases.store)
    cookie,token,_=connect(server)
    code,html,_=call(server,'/data-governance',cookie=cookie)
    assert code==200 and 'No local approval policy configured' in html
    fields=dict(csrf=token,revision='0',distinct_approver='yes',approval_ttl='300',confirm='yes')
    assert call(server,'/data-governance/action-policy',dict(fields,confirm='no'),cookie=cookie)[0]==403
    assert call(server,'/data-governance/action-policy',dict(fields,approval_ttl='59'),cookie=cookie)[0]==403
    assert call(server,'/data-governance/action-policy',fields,cookie=cookie)[0]==303
    policy=actions.get_policy(tenant.token)
    assert policy['revision']==1 and policy['distinct_approver'] is True and policy['approval_ttl']==300
    assert call(server,'/data-governance/action-policy',fields,cookie=cookie)[0]==403
    update=dict(fields,revision='1',approval_ttl='600')
    assert call(server,'/data-governance/action-policy',dict(update,revision='0'),cookie=cookie)[0]==403
    assert call(server,'/data-governance/action-policy',update,cookie=cookie)[0]==303
    policy=actions.get_policy(tenant.token)
    assert policy['revision']==2 and policy['approval_ttl']==600
    code,html,_=call(server,'/data-governance',cookie=cookie)
    assert code==200 and 'Policy revision 2' in html and 'A different owner/administrator must approve' in html


def test_lifecycle_preview_is_revision_bound_and_memory_cannot_be_revived(tenant,retention,cases,case,evidence,server):
    record=cases.propose_memory(tenant.token,case['id'],evidence['id'],uuid4(),'fact','case','policy',ttl_seconds=3*86400)
    with owner_connection(tenant.db) as db:
        db.execute("""UPDATE gabriel_identity.memory_records SET created_at=created_at-interval '2 days',
            expires_at=expires_at-interval '2 days' WHERE organization_id=%s AND id=%s""",(tenant.org,record['id']))
    cookie,token,_=connect(server)
    path='/data-governance/lifecycle'
    values=dict(csrf=token,days='45',case_days='20',backup_days='5',audit_days='120',memory_days='1',revision='0')
    code,body,_=call(server,path,values,cookie=cookie)
    assert code==200 and 'Preview before saving' in body and 'Memory with remaining original lifetime' in body
    assert 'No retention policy configured' in call(server,'/data-governance',cookie=cookie)[1]
    fields=dict(values,confirm='yes',approval=re.search(r'name="approval" value="([a-f0-9]{64})"',body)[1])
    assert call(server,path,dict(fields,audit_days='1'),cookie=cookie)[0]==403
    assert call(server,path,fields,cookie=cookie)[0]==303
    assert call(server,path,fields,cookie=cookie)[0]==403
    retention.set_retention(tenant.token,10)
    policy=retention.get_retention(tenant.token)
    assert policy['memory_days']==1 and policy['backup_days']==5 and policy['floor_days']==45
    assert cases.list_memory(tenant.token,case['id'])['records'][0]['status']=='expired'
    retention.lifecycle(tenant.token,dict(days=10,case_days=20,audit_days=120,memory_days=30,backup_days=5),2,apply=True)
    assert cases.list_memory(tenant.token,case['id'])['records'][0]['status']=='expired'


def test_org_governance_queue_separates_holds_and_prepared_dispositions_by_tenant(tenant,retention,aged,server):
    cookie,token,_=connect(server)
    path='/data-governance'
    assert path in call(server,'/operations',cookie=cookie)[1]
    assert call(server,path)[0]==403 and call(server,path,dict(csrf=token),cookie=cookie)[0]==403
    assert 'No active holds or prepared dispositions' in call(server,path,cookie=cookie)[1]
    held=retention.create_case(tenant.token,'Generated case on hold')
    hold=retention.place_hold(tenant.token,held['id'],'Generated private governance reason')
    request=retention.propose_purge(tenant.token,aged.evidence['id'],uuid4(),'Generated private pending rationale')
    retention.approve_purge(aged.token,request['id'],request['digest'])
    attempt=retention.prepare_purge(tenant.token,request['id'])
    password=secrets.token_urlsafe(24)
    foreign_org,_=provision_organization(tenant.db.owner,'Other generated governance tenant','owner',password)
    foreign=retention.login(foreign_org,'owner',password).token
    other=retention.create_case(foreign,'Other tenant generated hold')
    retention.place_hold(foreign,other['id'],'Generated foreign hold reason')
    code,html,_=call(server,path,cookie=cookie)
    assert code==200
    held_link=f'/cases/{held["id"]}/governance'
    pending_link=f'/cases/{aged.case["id"]}/governance'
    assert html.index(pending_link)<html.index(held_link)
    assert ('href="'+held_link+'">'+held['title']+'</a></td><td>Open</td><td>1</td><td>0</td>') in html
    assert ('href="'+pending_link+'">'+aged.case['title']+'</a></td><td>Closed</td><td>0</td><td>1</td>') in html
    assert all(value not in html for value in ('Other tenant generated hold',str(other['id']),str(hold['id']),str(attempt['id']),
        'Generated private',request['digest'],CONTENT))
    assert aged.path.exists()
    assert retention.get_purge(tenant.token,request['id'])['attempt']['state']=='prepared'


@pytest.mark.parametrize('boot',['analyst','viewer'],indirect=True)
def test_org_governance_queue_requires_current_privileged_role(server):
    cookie,_,_=connect(server)
    assert '/data-governance' not in call(server,'/operations',cookie=cookie)[1]
    assert call(server,'/data-governance',cookie=cookie)[0]==403


def test_existing_case_association_migrates_without_inferred_confidence(tenant,cases,case,evidence):
    from gabriel.identity.case_workflow import case_associations,record_case_association
    from gabriel.identity.service import migrate
    from testing.gabriel_identity.test_cases_integration import intake

    other=cases.create_case(tenant.token,'Generated pre-confidence candidate')
    linked=intake(tenant,cases,other)
    rationale='Preserve a historical candidate without implying a judgment'
    record_case_association(cases,tenant.token,case['id'],other['id'],evidence['id'],linked['id'],0,'candidate',rationale)
    before,_=case_associations(cases,tenant.token,case['id'])
    assert len(before)==1
    from testing.gabriel_identity.db_history import remove_v43
    with owner_connection(tenant.db) as conn:
        remove_v43(conn)
        conn.execute('ALTER TABLE gabriel_identity.case_associations DROP COLUMN review_confidence')
        conn.execute('DROP TABLE gabriel_identity.finding_escalation_decisions,gabriel_identity.finding_escalation_assignments,gabriel_identity.finding_escalations')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version IN (39,40,41,42)')
    migrate(tenant.db.owner)
    after,_=case_associations(cases,tenant.token,case['id'])
    assert after==before and after[0]['review_confidence']=='unassessed'


def test_exact_evidence_overlap_is_admin_only_and_does_not_create_association(tenant,cases,case,evidence):
    from gabriel.identity.case_workflow import exact_evidence_overlap_candidates
    from gabriel.identity.service import AccessDenied

    other=cases.create_case(tenant.token,'Generated exact-byte overlap case')
    duplicate=cases.acquire(tenant.token,other['id'],uuid4(),CONTENT,'approved artifact fixture',approved=True,
        event_time='2026-01-01T00:00:00+00:00')
    different=cases.create_case(tenant.token,'Generated nonmatching case')
    cases.acquire(tenant.token,different['id'],uuid4(),'Different generated evidence','approved artifact fixture',
        approved=True,event_time='2026-01-01T00:00:00+00:00')

    candidates,truncated=exact_evidence_overlap_candidates(cases,tenant.token,case['id'])
    assert not truncated and len(candidates)==1
    item=candidates[0]
    assert (item['local_evidence'],item['other_case'],item['other_title'],item['other_evidence'])==(
        str(evidence['id']),str(other['id']),other['title'],str(duplicate['id']))
    assert item['meaning']=='verified_same_bytes_relationship_not_assessed'
    assert 'digest' not in item and CONTENT not in repr(item)
    with owner_connection(tenant.db) as conn:
        assert not conn.execute('SELECT 1 FROM gabriel_identity.case_associations WHERE organization_id=%s',(tenant.org,)).fetchone()
        assert conn.execute("SELECT count(*) AS n FROM gabriel_identity.custody_events WHERE organization_id=%s AND evidence_id IN (%s,%s) AND event='accessed'",
            (tenant.org,evidence['id'],duplicate['id'])).fetchone()['n']==2

    password=secrets.token_urlsafe(24)
    cases.create_member(tenant.token,'overlap-viewer',password,'viewer')
    viewer_token=cases.login(tenant.org,'overlap-viewer',password).token
    with pytest.raises(AccessDenied):
        exact_evidence_overlap_candidates(cases,viewer_token,case['id'])


def test_finding_escalation_is_bound_auditable_and_never_executes(tenant,cases,case,evidence,server):
    from gabriel.identity.case_workflow import decide_finding_escalation,finding_escalations,read_finding_escalation
    from gabriel.identity.service import AccessDenied

    password=secrets.token_urlsafe(24)
    reviewer=cases.create_member(tenant.token,'escalation-reviewer',password,'admin')
    outsider=cases.create_member(tenant.token,'unrelated-analyst',password,'analyst')
    foreign_org,foreign_owner=provision_organization(tenant.db.owner,'Foreign escalation fixture','foreign-owner',password)
    reviewer_token=cases.login(tenant.org,'escalation-reviewer',password).token
    outsider_token=cases.login(tenant.org,'unrelated-analyst',password).token
    foreign_token=cases.login(foreign_org,'foreign-owner',password).token
    cookie,csrf_token,_=connect(server)
    base='/cases/'+str(case['id'])+'/triage'
    assert call(server,base,triage_fields(csrf_token,evidence),cookie=cookie)[0]==303
    assert 'Accountable reviewer' in call(server,base,cookie=cookie)[1]
    fields=dict(csrf=csrf_token,revision='1',reviewer_id=str(reviewer),rationale='Generated handoff, verify the scope',
                next_step='Review another approved source <locally>',confirm='yes')
    for change in ({'confirm':'no'},{'revision':'2'},{'reviewer_id':str(outsider)},{'reviewer_id':str(foreign_owner)}):
        assert call(server,base+'/escalate',dict(fields,**change),cookie=cookie)[0]==403
    code,_,headers=call(server,base+'/escalate',fields,cookie=cookie)
    assert code==303 and headers['Location'].startswith('/escalations/')
    path=headers['Location']; item_id=path.rsplit('/',1)[-1]
    assert call(server,base+'/escalate',fields,cookie=cookie)[2]['Location']==path
    assert call(server,base+'/escalate',dict(fields,next_step='Different proposal'),cookie=cookie)[0]==403
    assert path in call(server,'/escalations',cookie=cookie)[1]
    assert 'Review finding escalations' in call(server,'/reviews',cookie=cookie)[1]
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Revision 1' in html and 'Generated analyst rationale' in html
    assert 'Review another approved source &lt;locally&gt;' in html and str(evidence['id']) in html
    assert 'escalation-reviewer' in html and CONTENT not in html and 'Record local review' not in html
    assert call(server,path,dict(csrf=csrf_token,decision='acknowledged',rationale='Attempted override',confirm='yes'),cookie=cookie)[0]==403
    for token in (outsider_token,foreign_token):
        assert finding_escalations(cases,token)==([],False)
        with pytest.raises(AccessDenied,match='escalation_not_accessible'):
            read_finding_escalation(cases,token,item_id)
    assert read_finding_escalation(cases,reviewer_token,item_id)['may_decide']
    assert call(server,base,triage_fields(csrf_token,evidence,revision='1',priority='routine'),cookie=cookie)[0]==303
    decide_finding_escalation(cases,reviewer_token,item_id,'acknowledged','Review received; further verification needed')
    with pytest.raises(AccessDenied,match='escalation_decision_not_permitted'):
        decide_finding_escalation(cases,reviewer_token,item_id,'declined','Do not overwrite the record')
    html=call(server,path,cookie=cookie)[1]
    assert 'Acknowledged' in html and 'further verification needed' in html and 'Revision 1' in html and 'Priority urgent' in html
    with owner_connection(tenant.db) as conn:
        events=conn.execute("""SELECT event FROM gabriel_identity.audit_events
            WHERE organization_id=%s AND target_id=%s ORDER BY created_at""",(tenant.org,item_id)).fetchall()
        assert [row['event'] for row in events]==['case.finding_escalated','case.escalation_acknowledged']
        row=conn.execute("""SELECT state FROM gabriel_identity.cases WHERE organization_id=%s AND id=%s""",
            (tenant.org,case['id'])).fetchone()
        assert row['state']=='open'
        assert not conn.execute("""SELECT 1 FROM gabriel_identity.action_requests
            WHERE organization_id=%s""",(tenant.org,)).fetchone()
        for table_name in ('finding_escalations','finding_escalation_decisions','finding_escalation_assignments'):
            assert not conn.execute("SELECT has_table_privilege('gabriel_identity_app',%s,'UPDATE,DELETE,TRUNCATE') AS editable",
                ('gabriel_identity.'+table_name,)).fetchone()['editable']


@pytest.mark.parametrize('boot',['analyst','viewer'],indirect=True)
def test_escalation_intake_rechecks_role_and_assignment(tenant,cases,case,evidence,server,request):
    from gabriel.identity.case_workflow import record_triage

    reviewer=cases.whoami(tenant.token).user_id
    member=next(row for row in cases.list_members(tenant.token) if row['username']=='workbench-viewer')
    record_triage(cases,tenant.token,case['id'],0,evidence['id'],'elevated','limited','low','Generated source assessment')
    cookie,csrf_token,_=connect(server)
    path='/cases/'+str(case['id'])+'/triage/escalate'
    fields=dict(csrf=csrf_token,revision='1',reviewer_id=str(reviewer),rationale='Please review the evidence',
                next_step='Inspect the linked source',confirm='yes')
    assert call(server,path,fields,cookie=cookie)[0]==403
    if request.node.callspec.params['boot']=='viewer':
        assert call(server,'/escalations',cookie=cookie)[0]==403
    else:
        cases.assign_case(tenant.token,case['id'],uuid4(),member['id'])
        code,_,headers=call(server,path,fields,cookie=cookie)
        assert code==303 and headers['Location'] in call(server,'/escalations',cookie=cookie)[1]
        cases.assign_case(tenant.token,case['id'],uuid4(),None)
        assert call(server,path,fields,cookie=cookie)[0]==403


@pytest.mark.parametrize('boot',['admin'],indirect=True)
def test_named_reviewer_can_decline_exact_escalation_in_workbench(tenant,cases,case,evidence,server):
    from gabriel.identity.case_workflow import record_triage,submit_finding_escalation

    reviewer=next(row for row in cases.list_members(tenant.token) if row['username']=='workbench-viewer')
    record_triage(cases,tenant.token,case['id'],0,evidence['id'],'elevated','limited','low','Generated source assessment')
    item_id=submit_finding_escalation(cases,tenant.token,case['id'],1,reviewer['id'],'Request a second set of eyes',
        'Compare the evidence with another scoped source')
    cookie,csrf_token,_=connect(server)
    path='/escalations/'+item_id
    assert 'Record local review' in call(server,path,cookie=cookie)[1]
    fields=dict(csrf=csrf_token,decision='declined',rationale='Evidence is insufficient for the requested review',confirm='yes')
    assert call(server,path,dict(fields,csrf='wrong'),cookie=cookie)[0]==403
    assert call(server,path,dict(fields,decision='execute'),cookie=cookie)[0]==403
    assert call(server,path,fields,cookie=cookie)[0]==303
    assert call(server,path,fields,cookie=cookie)[0]==403
    html=call(server,path,cookie=cookie)[1]
    assert 'Declined' in html and 'Evidence is insufficient' in html and 'Record local review' not in html


def test_reported_cross_case_indicator_comparison_cites_sources_but_never_verifies_identity(tenant,cases,case,evidence,server):
    from gabriel.identity.specialist_analysis import validate_document
    from testing.gabriel_identity.test_cases_integration import intake,row_and_file
    from testing.gabriel_identity.test_specialist_analysis_integration import intake as typed_intake

    other=cases.create_case(tenant.token,'Generated artifact indicator second case')
    second_source=intake(tenant,cases,other)
    data=dict(analysis='examine_file_metadata',artifact_digest='a'*64,artifact_kind='file_metadata',
        state='present',integrity='unknown',custody='complete',record_count=1,clock_state='unknown',authorized='unknown')
    initial,first=typed_intake(tenant,cases,case,evidence,'forensic_artifact',data)
    validate_document(initial,case['id'])
    raw,second=typed_intake(tenant,cases,other,second_source,'forensic_artifact',data)
    raw['facts'].append(dict(raw['facts'][0],id=str(uuid4())))
    duplicated=cases.acquire(tenant.token,other['id'],uuid4(),json.dumps(raw),'Generated repeated reported assertion',approved=True)
    other_report,different=typed_intake(tenant,cases,other,second_source,'forensic_artifact',dict(data,artifact_digest='b'*64))
    validate_document(other_report,other['id'])
    raw['facts'][0]['evidence_id']=str(evidence['id'])
    raw['facts'][0]['evidence_digest']=evidence['digest']
    wrong_source=cases.acquire(tenant.token,other['id'],uuid4(),json.dumps(raw),'Generated invalid source assertion',approved=True)
    cookie,csrf_token,_=connect(server)
    base='/cases/'+str(case['id'])
    dest='/cases/'+str(other['id'])
    path=base+'/compare-indicators'
    assert path in call(server,base+'/compare-evidence',cookie=cookie)[1]
    form=dict(csrf=csrf_token,local_evidence=str(first['id']),other_case=str(other['id']),
              other_evidence=str(second['id']),confirm='yes')
    assert call(server,path,dict(form,confirm='no'),cookie=cookie)[0]==403
    assert call(server,path,dict(form,other_case=str(uuid4())),cookie=cookie)[0]==403
    assert call(server,path,dict(form,other_evidence=str(first['id'])),cookie=cookie)[0]==403
    assert 'Insufficient supported reports' in call(server,path,dict(form,other_evidence=str(second_source['id'])),cookie=cookie)[1]
    assert 'No matching reported indicators' in call(server,path,dict(form,other_evidence=str(different['id'])),cookie=cookie)[1]
    assert 'Source verification unavailable' in call(server,path,dict(form,other_evidence=str(wrong_source['id'])),cookie=cookie)[1]
    code,html,_=call(server,path,dict(form,other_evidence=str(duplicated['id'])),cookie=cookie)
    assert code==200 and 'Candidate reported indicator match; identity not verified.' in html
    assert 'File Metadata</td><td>1</td>' in html and base+'/evidence/'+str(evidence['id']) in html
    assert dest+'/evidence/'+str(second_source['id']) in html
    assert data['artifact_digest'] not in html and CONTENT not in html
    with owner_connection(tenant.db) as conn:
        audit=conn.execute("""SELECT DISTINCT target_id FROM gabriel_identity.audit_events
            WHERE organization_id=%s AND event='evidence.cross_case_indicator_source_checked'""",(tenant.org,)).fetchall()
        assert {r['target_id'] for r in audit}=={evidence['id'],second_source['id']}
        assert not conn.execute('SELECT 1 FROM gabriel_identity.case_associations WHERE organization_id=%s',(tenant.org,)).fetchone()

    _,file_path=row_and_file(tenant,cases,second_source)
    original=file_path.read_bytes()
    original_mode=file_path.stat().st_mode & 0o777
    # Corrupt only the synthetic object, then restore its normal read-only mode.
    file_path.chmod(original_mode | 0o200)
    try:
        file_path.write_bytes(original[:-1]+bytes([original[-1] ^ 1]))
    finally:
        file_path.chmod(original_mode)
    code,html,_=call(server,path,form,cookie=cookie)
    assert code==200 and 'Source verification unavailable' in html and 'Distinct reported matches' not in html


@pytest.mark.parametrize('boot',['analyst','viewer'],indirect=True)
def test_reported_indicator_comparison_requires_privileged_role(case,server):
    cookie,csrf_token,_=connect(server)
    path='/cases/'+str(case['id'])+'/compare-indicators'
    assert call(server,path,cookie=cookie)[0]==403
    assert call(server,path,dict(csrf=csrf_token,local_evidence=str(uuid4()),other_case=str(uuid4()),
                               other_evidence=str(uuid4()),confirm='yes'),cookie=cookie)[0]==403


def test_escalation_review_targets_flag_attention_without_reassigning(tenant,cases,case,evidence,server):
    from gabriel.identity.case_workflow import decide_finding_escalation,record_triage,submit_finding_escalation
    from testing.gabriel_identity.test_cases_integration import intake

    password=secrets.token_urlsafe(24)
    reviewer=cases.create_member(tenant.token,'target-escalation-admin',password,'admin')
    reviewer_token=cases.login(tenant.org,'target-escalation-admin',password).token
    unavailable=cases.create_member(tenant.token,'unavailable-escalation-admin',password,'admin')
    waiting=cases.create_case(tenant.token,'Generated untimed unavailable case')
    ordinary=cases.create_case(tenant.token,'Generated unflagged case')
    for current,source in ((case,evidence),(waiting,intake(tenant,cases,waiting)),(ordinary,intake(tenant,cases,ordinary))):
        record_triage(cases,tenant.token,current['id'],0,source['id'],'elevated','limited','low','Generated source review')
    cookie,csrf_token,_=connect(server)
    path='/cases/'+str(case['id'])+'/triage/escalate'
    fields=dict(csrf=csrf_token,revision='1',reviewer_id=str(reviewer),rationale='Generated timed handoff',
                next_step='Review local records',confirm='yes',review_minutes='15')
    assert call(server,path,dict(fields,review_minutes='999999'),cookie=cookie)[0]==403
    result=call(server,path,fields,cookie=cookie)
    assert result[0]==303
    timed=result[2]['Location']; item_id=timed.rsplit('/',1)[-1]
    assert call(server,path,fields,cookie=cookie)[2]['Location']==timed
    assert call(server,path,dict(fields,review_minutes='60'),cookie=cookie)[0]==403
    assert 'Overdue' not in call(server,timed,cookie=cookie)[1]
    second=submit_finding_escalation(cases,tenant.token,waiting['id'],1,unavailable,'Generated untimed handoff','Review local records')
    third=submit_finding_escalation(cases,tenant.token,ordinary['id'],1,reviewer,'Generated normal handoff','Review scoped records')
    cases.set_membership(tenant.token,unavailable,'analyst',True)
    with owner_connection(tenant.db) as conn:
        conn.execute("""UPDATE gabriel_identity.finding_escalations SET created_at=statement_timestamp()-interval '20 minutes'
            WHERE organization_id=%s AND id=%s""",(tenant.org,item_id))
    code,html,_=call(server,'/escalations',cookie=cookie)
    assert code==200 and '>Overdue<' in html and '>Reviewer unavailable<' in html
    assert html.index(timed)<html.index('/escalations/'+second)<html.index('/escalations/'+third)
    assert '>None selected<' in html and 'do not notify anyone' in html
    code,queue,headers=call(server,'/operations/reminders',cookie=cookie)
    assert code==200 and "connect-src 'self'" in headers['Content-Security-Policy']
    assert 'time elapsed · Escalated' in queue and 'reviewer unavailable · Escalated' in queue
    assert timed in queue and second in queue and third in queue
    view=re.search(r'data-view="([a-f0-9]{64})"',queue)[1]
    poll='/operations/notifications'
    assert call(server,poll,cookie=cookie,headers={'X-Gabriel-View':'expired'})[0]==403
    code,raw,headers=call(server,poll,cookie=cookie,headers={'X-Gabriel-View':view})
    assert code==200 and headers['Cache-Control']=='no-store' and headers['Content-Type']=='application/json'
    summary=json.loads(raw)
    assert set(summary)=={'revision','count','escalated','incomplete'}
    assert summary['count']==3 and summary['escalated']==2 and not summary['incomplete']
    assert item_id not in raw and waiting['title'] not in raw
    assert 'target-escalation-admin' in call(server,timed,cookie=cookie)[1]
    for days in (7,30):
        code,report,_=call(server,f'/operations/report/{days}',cookie=cookie)
        assert code==200 and 'Finding review backlog' in report
        assert '>Pending review</td><td>3<' in report
        assert '>Past a recorded target</td><td>1<' in report
        assert '>With an unavailable reviewer</td><td>1<' in report
        assert item_id not in report and waiting['title'] not in report and 'target-escalation-admin' not in report
    decide_finding_escalation(cases,reviewer_token,item_id,'acknowledged','Reviewed after the target')
    assert timed not in call(server,'/operations/reminders',cookie=cookie)[1]
    with owner_connection(tenant.db) as conn:
        conn.execute("""UPDATE gabriel_identity.finding_escalations SET created_at=statement_timestamp()-interval '61 minutes'
            WHERE organization_id=%s AND id=%s""",(tenant.org,third))
    refreshed=json.loads(call(server,poll,cookie=cookie,headers={'X-Gabriel-View':view})[1])
    assert refreshed['count']==refreshed['escalated']==2 and refreshed['revision']!=summary['revision']
    detail=call(server,timed,cookie=cookie)[1]
    assert 'Acknowledged' in detail and 'Overdue' not in detail
    report=call(server,'/operations/report/7',cookie=cookie)[1]
    assert '>Pending review</td><td>2<' in report
    assert '>Past a recorded target</td><td>0<' in report
    assert '>With an unavailable reviewer</td><td>1<' in report
    with owner_connection(tenant.db) as conn:
        rows=conn.execute("""SELECT review_minutes,reviewer_id FROM gabriel_identity.finding_escalations
            WHERE organization_id=%s AND id=%s""",(tenant.org,item_id)).fetchall()
        assert rows==[dict(review_minutes=15,reviewer_id=reviewer)]
        assert not conn.execute('SELECT 1 FROM gabriel_identity.action_requests WHERE organization_id=%s',(tenant.org,)).fetchone()


def test_v40_finding_escalation_migrates_without_implied_review_target(tenant,cases,case,evidence):
    from gabriel.identity.case_workflow import decide_finding_escalation,read_finding_escalation,record_triage,submit_finding_escalation
    from gabriel.identity.service import migrate

    password=secrets.token_urlsafe(24)
    reviewer=cases.create_member(tenant.token,'historical-escalation-admin',password,'admin')
    record_triage(cases,tenant.token,case['id'],0,evidence['id'],'routine','limited','low','Generated older triage')
    item_id=submit_finding_escalation(cases,tenant.token,case['id'],1,reviewer,'Untimed historical handoff','Review source')
    reviewer_token=cases.login(tenant.org,'historical-escalation-admin',password).token
    decide_finding_escalation(cases,reviewer_token,item_id,'declined','Original historical decision')
    from testing.gabriel_identity.db_history import remove_v43
    with owner_connection(tenant.db) as conn:
        remove_v43(conn)
        conn.execute('ALTER TABLE gabriel_identity.finding_escalation_decisions DROP COLUMN assignment_revision')
        conn.execute('DROP TABLE gabriel_identity.finding_escalation_assignments')
        conn.execute('''ALTER TABLE gabriel_identity.finding_escalation_decisions ADD CONSTRAINT historical_initial_reviewer_fk
            FOREIGN KEY (organization_id,escalation_id,reviewer_id)
            REFERENCES gabriel_identity.finding_escalations(organization_id,id,reviewer_id)''')
        conn.execute('ALTER TABLE gabriel_identity.finding_escalations DROP COLUMN review_minutes')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version IN (41,42)')
    migrate(tenant.db.owner)
    row=read_finding_escalation(cases,tenant.token,item_id)
    assert row['reviewer_id']==reviewer and row['effective_reviewer_id']==reviewer and row['assignment_revision']==1
    assert row['review_due_at'] is None and row['overdue'] is False and not row['reassignments']
    assert row['decision']=='declined' and row['decision_rationale']=='Original historical decision'


def test_unavailable_escalation_reviewer_replacement_is_explicit_scoped_and_append_only(tenant,cases,case,evidence,server):
    from gabriel.identity.case_workflow import (decide_finding_escalation,read_finding_escalation,
        reassign_finding_reviewer,record_triage,submit_finding_escalation)
    from gabriel.identity.service import AccessDenied

    password=secrets.token_urlsafe(24)
    original=cases.create_member(tenant.token,'original-reviewer',password,'admin')
    replacement=cases.create_member(tenant.token,'replacement-reviewer',password,'admin')
    other=cases.create_member(tenant.token,'unappointed-reviewer',password,'admin')
    cases.create_member(tenant.token,'analyst-for-handoff',password,'analyst')
    replacement_token=cases.login(tenant.org,'replacement-reviewer',password).token
    other_token=cases.login(tenant.org,'unappointed-reviewer',password).token
    analyst_token=cases.login(tenant.org,'analyst-for-handoff',password).token
    foreign_org,foreign=provision_organization(tenant.db.owner,'Foreign replacement fixture','foreign-owner',password)
    foreign_token=cases.login(foreign_org,'foreign-owner',password).token
    record_triage(cases,tenant.token,case['id'],0,evidence['id'],'elevated','limited','low','Generated source-bound assessment')
    item_id=submit_finding_escalation(cases,tenant.token,case['id'],1,original,'Handoff fixture','Review the cited source',review_minutes=60)
    initial=read_finding_escalation(cases,tenant.token,item_id)
    cookie,csrf_token,_=connect(server)
    path='/escalations/'+item_id
    fields=dict(csrf=csrf_token,assignment_revision='1',replacement=str(replacement),rationale='Prior reviewer unavailable',confirm='yes')
    assert call(server,path,fields,cookie=cookie)[0]==403
    assert 'Record reviewer replacement' not in call(server,path,cookie=cookie)[1]
    cases.set_membership(tenant.token,original,'analyst',True)
    assert 'Record reviewer replacement' in call(server,path,cookie=cookie)[1]
    for override in (dict(confirm='no'),dict(assignment_revision='2'),dict(replacement=str(foreign)),
                     dict(replacement=str(cases.whoami(tenant.token).user_id))):
        assert call(server,path,dict(fields,**override),cookie=cookie)[0]==403
    for unauthorized in (analyst_token,foreign_token):
        with pytest.raises(AccessDenied):
            reassign_finding_reviewer(cases,unauthorized,item_id,1,replacement,'Generated denied attempt')
    assert call(server,path,fields,cookie=cookie)[0]==303
    assert call(server,path,fields,cookie=cookie)[0]==403
    code,html,_=call(server,path,cookie=cookie)
    assert code==200 and 'Original reviewer: original-reviewer' in html and 'replacement-reviewer' in html
    assert 'Prior reviewer unavailable' in html and 'Record local review' not in html
    updated=read_finding_escalation(cases,replacement_token,item_id)
    assert updated['review_due_at']==initial['review_due_at'] and updated['assignment_revision']==2
    assert updated['evidence_id']==initial['evidence_id'] and updated['effective_reviewer_id']==replacement
    cases.set_membership(tenant.token,original,'admin',True)
    original_token=cases.login(tenant.org,'original-reviewer',password).token
    for token,revision in ((original_token,2),(replacement_token,1),(other_token,2)):
        with pytest.raises(AccessDenied,match='escalation_decision_not_permitted'):
            decide_finding_escalation(cases,token,item_id,'acknowledged','Generated denied decision',expected_revision=revision)
    decide_finding_escalation(cases,replacement_token,item_id,'acknowledged','Generated replacement decision',expected_revision=2)
    cases.set_membership(tenant.token,replacement,'analyst',True)
    assert call(server,path,dict(fields,assignment_revision='2',replacement=str(other)),cookie=cookie)[0]==403
    assert 'Acknowledged' in call(server,path,cookie=cookie)[1]
    with owner_connection(tenant.db) as conn:
        assert conn.execute("""SELECT revision,reviewer_id FROM gabriel_identity.finding_escalation_assignments
            WHERE organization_id=%s AND escalation_id=%s ORDER BY revision""",(tenant.org,item_id)).fetchall()==[
                dict(revision=1,reviewer_id=original),dict(revision=2,reviewer_id=replacement)]
        assert conn.execute("""SELECT assignment_revision,reviewer_id FROM gabriel_identity.finding_escalation_decisions
            WHERE organization_id=%s AND escalation_id=%s""",(tenant.org,item_id)).fetchone()==dict(assignment_revision=2,reviewer_id=replacement)
        assert conn.execute("""SELECT count(*) AS n FROM gabriel_identity.audit_events
            WHERE organization_id=%s AND target_id=%s AND event='case.escalation_reviewer_reassigned'""",
            (tenant.org,item_id)).fetchone()['n']==1
        assert not conn.execute('SELECT 1 FROM gabriel_identity.action_requests WHERE organization_id=%s',(tenant.org,)).fetchone()


def test_organization_report_counts_scoped_investigations_and_separates_window_from_snapshot(tenant,retention,aged,server):
    from gabriel.identity.service import InvalidIdentityInput

    cookie,csrf_token,_=connect(server)
    seven='/operations/report/7';thirty='/operations/report/30'
    assert seven in call(server,'/operations',cookie=cookie)[1]
    assert call(server,seven)[0]==403 and call(server,seven,dict(csrf=csrf_token),cookie=cookie)[0]==403
    with pytest.raises(InvalidIdentityInput,match='invalid_organization_report_window'):
        retention.workbench_organization_report(tenant.token,14)
    older=retention.create_case(tenant.token,'Older generated investigation')
    recent=retention.create_case(tenant.token,'Recent generated investigation')
    retention.create_case(tenant.token,'Generated performance-only case',purpose='performance_test')
    with owner_connection(tenant.db) as conn:
        conn.execute("UPDATE gabriel_identity.cases SET created_at=clock_timestamp()-interval '8 days' WHERE organization_id=%s AND id=%s",
                     (tenant.org,older['id']))
    for reason in ('Generated hold one','Generated hold two'):
        retention.place_hold(tenant.token,recent['id'],reason)
    pending=retention.propose_purge(tenant.token,aged.evidence['id'],uuid4(),'Generated disposition request')
    retention.approve_purge(aged.token,pending['id'],pending['digest'])
    retention.prepare_purge(tenant.token,pending['id'])
    password=secrets.token_urlsafe(24)
    org,_=provision_organization(tenant.db.owner,'External generated organization','other-owner',password)
    other_token=retention.login(org,'other-owner',password).token
    other=retention.create_case(other_token,'Foreign generated investigation')
    retention.place_hold(other_token,other['id'],'Do not include foreign hold')
    foreign=retention.workbench_organization_report(other_token,7)
    assert foreign['open_now']==1 and foreign['closed_now']==0 and foreign['cases_with_pending_disposition']==0
    found=retention.workbench_organization_report(tenant.token,7)
    assert (found['end_at']-found['start_at']).total_seconds()==7*86400
    assert found['open_now']==2 and found['closed_now']==1 and found['cases_on_hold']==1
    assert found['cases_with_pending_disposition']==1 and found['closed_in_window']==1
    assert retention.workbench_organization_report(tenant.token,30)['opened_in_window']==found['opened_in_window']+1
    code,html,_=call(server,seven,cookie=cookie)
    assert code==200 and 'Rolling 7 days' in html and 'Current snapshot' in html
    assert '>With active holds</td><td>1<' in html and '>With prepared dispositions</td><td>1<' in html
    assert not any(x in html for x in (recent['title'],older['title'],other['title'],str(recent['id']),str(other['id']),pending['digest']))
    assert '>Opened in period</td><td>'+str(found['opened_in_window'])+'<' in html
    code,html,_=call(server,thirty,cookie=cookie)
    assert code==200 and 'Rolling 30 days' in html and 'end excluded' in html
    assert '>Opened in period</td><td>'+str(found['opened_in_window']+1)+'<' in html


@pytest.mark.parametrize('boot',['analyst','viewer'],indirect=True)
def test_organization_report_does_not_grant_access_to_analyst_or_viewer(server):
    cookie,_,_=connect(server)
    assert '/operations/report/7' not in call(server,'/operations',cookie=cookie)[1]
    assert all(call(server,path,cookie=cookie)[0]==403 for path in ('/operations/report/7','/operations/report/30'))


def test_organization_report_counts_current_open_case_ownership_only(tenant,retention,aged,server):
    old=retention.create_case(tenant.token,'Generated cleared ownership')
    recent=retention.create_case(tenant.token,'Generated unavailable ownership')
    assigned=retention.create_case(tenant.token,'Generated active ownership')
    retention.create_case(tenant.token,'Generated unassigned performance case',purpose='performance_test')
    member=retention.create_member(tenant.token,'report-analyst',secrets.token_urlsafe(24),'analyst')
    retention.assign_case(tenant.token,old['id'],uuid4(),tenant.owner)
    retention.assign_case(tenant.token,old['id'],uuid4(),None)
    retention.assign_case(tenant.token,recent['id'],uuid4(),member)
    retention.assign_case(tenant.token,assigned['id'],uuid4(),tenant.owner)
    for days in (7,30):
        initial=retention.workbench_organization_report(tenant.token,days)
        assert initial['open_unassigned']==1 and initial['open_assignee_unavailable']==0
    retention.set_membership(tenant.token,member,'analyst',False)
    cookie,_,_=connect(server)
    for days in (7,30):
        result=retention.workbench_organization_report(tenant.token,days)
        assert result['open_now']==3 and result['closed_now']==1
        assert result['open_unassigned']==1 and result['open_assignee_unavailable']==1
        code,html,_=call(server,f'/operations/report/{days}',cookie=cookie)
        assert code==200 and 'Open case ownership' in html
        assert '>Open with no assignee</td><td>1<' in html
        assert '>Open with an unavailable assignee</td><td>1<' in html
        assert not any(value in html for value in (old['title'],recent['title'],assigned['title'],'report-analyst',str(member)))
    retention.set_membership(tenant.token,member,'analyst',True)
    assert retention.workbench_organization_report(tenant.token,7)['open_assignee_unavailable']==0

def test_case_response_proposal_workbench_requires_distinct_review_and_stays_plan_only(tenant,cases,case,evidence,server):
    from gabriel.identity.response_proposals import ResponseProposalService

    password=secrets.token_urlsafe(24)
    analyst=cases.create_member(tenant.token,'response-plan-analyst',password,'analyst')
    analyst_token=cases.login(tenant.org,'response-plan-analyst',password).token
    proposals=ResponseProposalService(tenant.db.app,cases.store)
    submitted=proposals.propose(analyst_token,case['id'],uuid4(),operation='contain_endpoint',
        target_reference='endpoint-7',rationale='Isolate the suspected endpoint',
        expected_effect='Stop suspected lateral movement',preconditions=['Owner confirms assignment'],
        dependencies=['Endpoint isolation approval'],rollback='Release isolation and verify connectivity',
        verification='Check heartbeat and timeline',evidence_ids=[evidence['id']])

    cookie,_,_=connect(server)
    status,html,_=call(server,'/cases/'+str(case['id']),cookie=cookie)
    assert status==200 and '/cases/'+str(case['id'])+'/responses' in html
    status,html,_=call(server,'/cases/'+str(case['id'])+'/responses/'+submitted['id'],cookie=cookie)
    assert status==200 and 'External action authorized: no' in html and 'Execution: unavailable.' in html
    fields=dict(csrf=csrf(html),digest=submitted['digest'],decision='accept_for_planning',rationale='Reviewed for planning only')
    status,_,headers=call(server,'/cases/'+str(case['id'])+'/responses/'+submitted['id'],fields,cookie=cookie)
    assert status==303 and headers['Location'].endswith('/'+submitted['id'])
    status,html,_=call(server,headers['Location'],cookie=cookie)
    assert status==200 and 'accepted_for_planning' in html and 'Execution: unavailable.' in html
    assert not {'dispatch','approve_and_execute','execute_proposal'} & set(ResponseProposalService.__dict__)


def test_evidence_inventory_search_uses_case_scoped_metadata_and_cursor(tenant,cases,case,evidence,server):
    for _ in range(20):
        from testing.gabriel_identity.test_cases_integration import intake
        intake(tenant,cases,case)
    cookie,_,_=connect(server)
    path='/cases/'+str(case['id'])+'/evidence-inventory/all'
    status,html,_=call(server,path,cookie=cookie)
    assert status==200 and 'Search evidence metadata' in html
    evidence_rows=re.search(r'<tbody>(.*?)</tbody>',html,re.S)[1]
    assert 'approved artifact fixture' not in evidence_rows
    fields=dict(csrf=csrf(html),search='approved artifact fixture')
    status,_,headers=call(server,path,fields,cookie=cookie)
    assert status==303 and '/search/' in headers['Location']
    status,html,_=call(server,headers['Location'],cookie=cookie)
    assert status==200 and str(evidence['id']) not in html and 'No evidence records match' not in html
    evidence_rows=re.search(r'<tbody>(.*?)</tbody>',html,re.S)[1]
    assert 'approved artifact fixture' not in evidence_rows and 'Next evidence page' in html
    next_page=re.search(r'href="([^"]+/search/[^"]+/after/[^"]+)">Next evidence page',html)[1]
    status,next_html,_=call(server,next_page,cookie=cookie)
    assert status==200 and 'Next evidence page' not in next_html and 'Back to first page' in next_html
    assert str(evidence['id']) in next_html


def test_case_report_history_search_and_pagination_are_audited_metadata_only(tenant,cases,case,server):
    for _ in range(21):
        cases.case_report(tenant.token,case['id'])
    cookie,_,_=connect(server)
    path='/cases/'+str(case['id'])+'/report-history'
    status,html,_=call(server,path,cookie=cookie)
    assert status==200 and 'Search report history' in html
    assert 'not immutable report copies' in html and 'Next report history page' in html
    fields=dict(csrf=csrf(html),search=str(tenant.owner))
    status,_,headers=call(server,path,fields,cookie=cookie)
    assert status==303 and '/search/' in headers['Location']
    status,html,_=call(server,headers['Location'],cookie=cookie)
    assert status==200 and str(tenant.owner) in html and 'Next report history page' in html
    next_page=re.search(r'href="([^"]+/search/[^"]+/after/[^"]+)">Next report history page',html)[1]
    status,next_html,_=call(server,next_page,cookie=cookie)
    assert status==200 and 'Back to first page' in next_html


def test_audit_screen_searches_and_pages_within_tenant(tenant,cases,case,server):
    for _ in range(51):
        cases.case_report(tenant.token,case['id'])
    cookie,_,_=connect(server)
    status,html,_=call(server,'/audit',cookie=cookie)
    assert status==200 and 'Search audit activity' in html and 'Next audit page' in html
    fields=dict(csrf=csrf(html),search='case.report_generated')
    status,_,headers=call(server,'/audit',fields,cookie=cookie)
    assert status==303 and '/search/' in headers['Location']
    status,html,_=call(server,headers['Location'],cookie=cookie)
    assert status==200 and 'case.report_generated' in html and 'Next audit page' in html
    next_page=re.search(r'href="(/audit/search/[^"]+/after/[^"]+)">Next audit page',html)[1]
    status,next_html,_=call(server,next_page,cookie=cookie)
    assert status==200 and 'Back to first page' in next_html


def test_live_activity_history_search_and_cursor_navigation(tenant,cases,case,evidence,server):
    from testing.gabriel_identity.test_identity_integration import owner_connection
    from testing.gabriel_identity.test_specialist_analysis_integration import intake

    _,holder=intake(tenant,cases,case,evidence)
    run_ids=[]
    for index in range(33):
        run=cases.begin_coordinator(tenant.token,case['id'],uuid4(),input_evidence_id=holder['id'])
        run_id=run['id']
        run_ids.append(str(run_id))
        with owner_connection(tenant.db) as conn:
            conn.execute("""INSERT INTO gabriel_identity.hermes_runs
                (organization_id,run_id,input_evidence_id,model,specialist_model,key_scope,selected_leases,
                 provider,specialist_provider,analyst_question,state,activity)
                VALUES (%s,%s,%s,'test-model','test-model','personal','{}','openrouter','openrouter',
                    'Generated test question','completed',
                    '{"stage":"completed","delegated_roles":[],"specialists":[]}')""",
                (tenant.org,run_id,holder['id']))
    cookie,_,_=connect(server)
    base='/cases/'+str(case['id'])+'/gabriel/activity'
    status,html,_=call(server,base,cookie=cookie)
    assert status==200 and 'Next run history page' in html and any(run_id in html for run_id in run_ids)
    fields=dict(csrf=csrf(html),search='test-model')
    status,_,headers=call(server,base,fields,cookie=cookie)
    assert status==303 and '/search/' in headers['Location']
    status,html,_=call(server,headers['Location'],cookie=cookie)
    assert status==200 and 'test-model' in html and 'Next run history page' in html
    next_page=re.search(r'href="([^"]+/search/[^"]+/after/[^"]+)">Next run history page',html)[1]
    status,html,_=call(server,next_page,cookie=cookie)
    assert status==200 and 'Back to first page' in html
    status,payload,_=call(server,headers['Location']+'/status',cookie=cookie)
    assert status==200 and len(json.loads(payload)['runs'])==32

    
def test_detection_proposal_records_distinct_planning_review_only(tenant,cases,case,evidence):
    from gabriel.identity.detection_proposals import DetectionProposalService
    from gabriel.identity.service import AccessDenied

    service=DetectionProposalService(cases._dsn,cases.store)
    proposal=service.propose(tenant.token,case['id'],uuid4(),rule_name='generated-test-rule',
        rule_format='sigma_yaml',rule_text='title: Generated example\nlogsource:\n  category: canonical_event\ndetection:\n  selection:\n    event_type: process\n    outcome: observed\n  condition: selection',hypothesis='Detect the generated event',
        expected_behavior='Match only the generated event',benign_alternative='Routine generated activity',
        test_plan='Run against a held-out generated event set',evidence_ids=[evidence['id']])
    assert proposal['state']=='draft_submitted' and proposal['evidence_current']
    assert proposal['syntax_review']==dict(status='syntax_valid_subset',validator='gabriel-canonical-event-subset-v1',engine_tested=False)
    assert proposal['rule_validation']=='not_executed' and proposal['deployment_state']=='not_available'
    assert proposal['external_actions_authorized'] is False
    with pytest.raises(AccessDenied):
        service.decide(tenant.token,proposal['id'],proposal['digest'],'accept_for_planning','same person')
    password=secrets.token_urlsafe(24)
    cases.create_member(tenant.token,'detection-review-admin',password,'admin')
    reviewer=cases.login(tenant.org,'detection-review-admin',password).token
    result=service.decide(reviewer,proposal['id'],proposal['digest'],'accept_for_planning','Planning review only')
    assert result==dict(proposal_id=proposal['id'],state='accepted_for_planning',rule_validation='not_executed',
        deployment_state='not_available',external_actions_authorized=False)
    stored=service.read(tenant.token,proposal['id'])
    assert stored['decision']['rationale']=='Planning review only'


def test_oidc_workbench_login_blocks_local_password_and_sets_both_callback_cookies(tenant,cases,tmp_path):
    from io import BytesIO
    from urllib.parse import urlencode
    from gabriel.identity.workbench import Workbench

    issuer='https://login.example.test/tenant'
    subject='generated-member-subject'
    cases.link_oidc_identity(tenant.token,tenant.owner,issuer,subject)
    target='https://localhost:4444'
    directory=tmp_path/'oidc-workbench'
    prepare_workbench(cases,tenant.token,target,directory)
    configuration=read_document(directory/'workbench.json',private=True)

    class Flow:
        binding='A'*43
        state='generated-state'
        def start(self):
            return ('https://login.example.test/authorize?state='+self.state,self.binding)
        def finish(self,state,code,binding):
            assert (state,code,binding)==(self.state,'generated-code',self.binding)
            return dict(issuer=issuer,subject=subject,client_id='generated-client',
                issued_at=100,expires_at=200,auth_time=100,amr=['otp'],acr='urn:generated:mfa')
        def discard(self,state,binding):
            return None

    app=Workbench(cases,tenant.token,configuration,oidc_flow=Flow(),identity_mode='oidc')
    app._claimed=True

    def request(path,*,method='GET',query='',fields=None,cookie=None,fetch_site='same-origin'):
        body=urlencode(fields).encode() if fields is not None else b''
        environ={'REQUEST_METHOD':method,'PATH_INFO':path,'QUERY_STRING':query,
            'CONTENT_LENGTH':str(len(body)) if method=='POST' else '0',
            'CONTENT_TYPE':'application/x-www-form-urlencoded' if method=='POST' else '',
            'wsgi.url_scheme':'https','HTTP_HOST':'localhost:4444','HTTP_SEC_FETCH_SITE':fetch_site,
            'wsgi.input':BytesIO(body)}
        if method=='POST':environ['HTTP_ORIGIN']=target
        if cookie:environ['HTTP_COOKIE']=cookie
        response={}
        result=b''.join(app(environ,lambda status,headers:response.update(status=status,headers=headers)))
        return response['status'],result.decode(),response['headers']

    code,page,_=request('/login')
    assert code=='200 OK' and 'Continue to organization sign-in' in page
    assert 'Local pilot sign-in' not in page and 'name="password"' not in page
    code,_,headers=request('/login',method='POST',fields=dict(csrf='unused',
        organization_id=str(tenant.org),username='owner',password=tenant.password))
    assert code=='403 Forbidden' and not any(k.lower()=='set-cookie' for k,_ in headers)

    code,_,headers=request('/oidc/start')
    assert code=='303 See Other'
    binding_cookie=next(value.split(';',1)[0] for key,value in headers if key.lower()=='set-cookie')
    assert binding_cookie=='__Host-gabriel-oidc='+Flow.binding

    code,_,headers=request('/oidc/callback',query=urlencode({'state':Flow.state,'code':'generated-code'}),
        cookie=binding_cookie,fetch_site='cross-site')
    cookies=[value for key,value in headers if key.lower()=='set-cookie']
    assert code=='303 See Other' and headers[[key for key,_ in headers].index('Location')][1]=='/cases'
    assert len(cookies)==2
    assert cookies[0].startswith(COOKIE+'=gb1_') and cookies[1].startswith('__Host-gabriel-oidc=;')



def test_generated_workbench_recovery_screens(tenant, cases, case, evidence, monkeypatch):
    """Exercise hard-to-trigger WSGI branches with only generated failure inputs."""
    from io import BytesIO
    from types import SimpleNamespace
    from unittest.mock import Mock
    from gabriel.identity import workbench as wb, case_workflow

    app = wb.Workbench(cases, tenant.token, dict(endpoint='https://localhost:18442', ticket_digest='a'*64),
                       oidc_flow=SimpleNamespace(issuer="https://identity.example.org"))

    def check(path, code, heading, fields=None):
        environ = {'PATH_INFO':path, 'REQUEST_METHOD':'GET', 'HTTP_HOST':'localhost:18442',
                   'wsgi.url_scheme':'https', 'HTTP_COOKIE':COOKIE+'='+tenant.token}
        if fields is not None:
            body = urlencode(dict(fields, csrf=app._csrf_for(tenant.token))).encode()
            environ.update(REQUEST_METHOD='POST', HTTP_ORIGIN=app.target, CONTENT_LENGTH=str(len(body)),
                           CONTENT_TYPE='application/x-www-form-urlencoded')
            environ['wsgi.input'] = BytesIO(body)
        statuses = []
        html = b''.join(app(environ, lambda status, headers: statuses.append(int(status[:3])))).decode()
        assert statuses == [code]
        assert '<h1>'+heading+'</h1>' in html
        capture_generated_page(html)

    app._started -= 61
    check('/claim', 403, 'Access ticket expired')
    app._claimed = True
    check('/oidc/callback', 403, 'Organization sign-in unavailable')
    prefix = '/cases/'+str(case['id'])
    performance = cases.create_case(tenant.token, 'Generated benchmark', purpose='performance_test')
    check('/cases/'+str(performance['id'])+'/memory', 200, 'Performance test — learning disabled')
    check(prefix+'/attack-reviews', 200, 'No pending snapshot found', dict(request_id=uuid4(), next_snapshot='yes'))
    for start, end, title, code in [
            ('2026-01-01T00:00:00Z', '', 'Query plan not created', 400),
            ('invalid', 'invalid', 'Query plan not created', 400),
            ('2026-01-01T00:00:00Z', '2026-01-02T00:00:00Z', 'Wazuh query plan preview', 200)]:
        check('/console-compatibility/query-plan', code, title,
              {'search':'', 'from':start, 'to':end, 'limit':'25'})
    from gabriel.identity import investigation_tools, model_answer_reviews
    from gabriel.identity.search_drafts import SearchDraftService
    from gabriel.identity.detection_proposals import DetectionProposalService

    member = '/members/'+str(cases.whoami(tenant.token).user_id)+'/oidc'
    check(member, 200, 'Federated sign-in mapping')
    app._oidc_flow = None
    check(member, 200, 'Federated sign-in mapping')
    check('/hunt-playbooks', 200, 'Hunt playbook reviews')
    check('/environment', 200, 'Organization environment summary')
    check('/operations/entity-candidates', 200, 'Supplied entity-key candidates')
    check('/operations/entity-candidates', 200, 'Supplied entity-key candidates', dict(confirm='yes'))
    check(prefix+'/compare-entities', 200, 'Compare supplied entity keys')
    check(prefix+'/responses', 200, 'Response proposals')
    check(prefix+'/search-drafts', 200, 'Search drafts')
    draft = SearchDraftService(cases._dsn, cases.store).save(
        tenant.token, case['id'], uuid4(), source_label='Generated', purpose='Review generated evidence',
        query_text='event.kind:authentication')
    check(prefix+'/search-drafts', 200, 'Search drafts')
    check(prefix+'/search-drafts/'+str(draft['id']), 200, 'Saved search draft')
    proposal = DetectionProposalService(cases._dsn, cases.store).propose(
        tenant.token, case['id'], uuid4(), rule_name='generated-test-rule', rule_format='sigma_yaml',
        rule_text='title: Generated example', hypothesis='Review generated events',
        expected_behavior='Match generated events', benign_alternative='Routine generated activity',
        test_plan='Review generated evidence', evidence_ids=[evidence['id']])
    check(prefix+'/detection-proposals', 200, 'Detection change proposals')
    check(prefix+'/detection-proposals/'+str(proposal['id']), 200, 'Detection change proposal')
    from testing.gabriel_identity.test_specialist_analysis_integration import intake
    _, typed = intake(tenant, cases, case, evidence)
    run = cases.begin_coordinator(tenant.token, case['id'], uuid4(), input_evidence_id=typed['id'])
    cases.complete_coordinator(tenant.token, run['id'])
    check(prefix+'/coordinator/'+str(run['id'])+'/collaborate', 200, 'Cross-specialist detective synthesis')

    # Exercise the real report and review templates without a worker or a model.
    monkeypatch.setattr(investigation_tools, 'inspect', Mock(return_value=dict(report_evidence_id=evidence['id'])))
    check(prefix+'/tools', 200, 'Investigation tool report', dict(request_id=uuid4(),
          input_evidence_id=evidence['id'], role_tool='alert_triage/review_rules', approved='yes'))
    decision = dict(disposition='review_needed', claims=[dict(id='one', statement='Generated', references=['ref'])])
    answer = dict(evidence_id=evidence['id'], run_id=uuid4(), answer_digest='a'*64, result=dict(decision=decision),
                  manifest=dict(lineage=dict(ref=dict(evidence_id=evidence['id']))))
    review = dict(answer=answer, history=[], can_review=True, current_revision=0)
    monkeypatch.setattr(model_answer_reviews, 'get', Mock(return_value=review))
    check(prefix+'/model-answers/'+str(evidence['id']), 200, 'Review model answer')
    monkeypatch.setattr(case_workflow, 'submit_finding_escalation', Mock(side_effect=wb.EvidenceError()))
    check(prefix+'/triage/escalate', 409, 'Escalation not recorded',
          dict(revision='1', reviewer_id=uuid4(), rationale='Generated', next_step='Review', confirm='yes'))
    monkeypatch.setattr(wb, 'extension_package', lambda: None)
    app._browser_pairings[app._session_key(tenant.token)] = SimpleNamespace(
        case_id=str(case['id']), enabled=True, stop=Mock(side_effect=wb.IdentityError()))
    check(prefix+'/connect-tab/extension', 503, 'Extension unavailable', {})
    check(prefix+'/connect-tab/stop', 503, 'Disconnect not confirmed', {})
    monkeypatch.setattr(app, '_route', Mock(side_effect=RuntimeError('generated')))
    check('/cases', 500, 'Gabriel could not complete this request')


def test_parallel_discovery_and_group_stop(case,server,context,payload):
    from testing.gabriel_identity.test_browser_gateway_integration import ORIGIN,call as extension_call
    cookie,csrf_token,_=connect(server)
    path='/cases/'+str(case['id'])+'/connect-tab'
    csrf={'csrf':csrf_token}
    peers=[]
    for i in range(2):
        route='/additional' if i else '/start'
        fields=csrf if i else dict(csrf,extension_id=ORIGIN.rsplit('/',1)[1])
        code,html,_=call(server,path+route,fields,cookie=cookie)
        assert code==200
        ticket=re.search(r'<code>(gbc1_[A-Za-z0-9_-]{43})</code>',html)[1]
        tab=dict(context,extension_version='0.4.1',tab_id=7+i,document_id=str(uuid4()),
                 page_url=f'https://console-{i}.invalid/security')
        claim=dict(ticket=ticket,context=tab)
        assert extension_call(server,'workbench-offer',claim)[0]==200
        assert call(server,path+'/discover',csrf,cookie=cookie)[0]==403
        html=call(server,path,cookie=cookie)[1]
        approval=dict(csrf,discovery='yes',offer_id=re.search(r'name="offer_id" value="([a-f0-9]{32})"',html)[1])
        if i:
            assert call(server,path+'/discover',previous,cookie=cookie)[0]==403
        assert call(server,path+'/discover',approval,cookie=cookie)[0]==303
        previous=approval
        code,response,_=extension_call(server,'claim',claim)
        assert code==200
        info=response['result']
        assert info['discovery_enabled'] and info['scheduled_review_enabled'] and not info['ai_review_enabled']
        peers.append((tab,info['token']))
    def navigate(peer):
        tab,token=peer
        dest=tab['page_url'].replace('/security','/traffic')
        assert extension_call(server,'navigation-plan',dict(context=tab),token)[0]==200
        code,intent,_=extension_call(server,'navigation-prepare',dict(context=tab,request_id=str(uuid4()),destination_url=dest),token)
        assert code==200
        updated=dict(tab,page_url=dest,document_id=str(uuid4()))
        assert extension_call(server,'navigation-complete',dict(context=updated,intent_id=intent['result']['id']),token)[0]==200
        assert extension_call(server,'observe',dict(payload,request_id=str(uuid4()),context=updated),token)[0]==200
        return updated,token
    with ThreadPoolExecutor(max_workers=2) as pool:
        moved=list(pool.map(navigate,peers))
    assert call(server,path+'/stop',csrf,cookie=cookie)[0]==303
    for tab,token in moved:
        assert extension_call(server,'observe',dict(payload,context=tab,request_id=str(uuid4()),sequence=2),token)[0]==403


@pytest.fixture(params=[False,True],ids=['rules','local-supervisor'])
def generated_supervisor(tmp_path,monkeypatch,request):
    if not request.param:
        monkeypatch.delenv('GABRIEL_HERMES_QUEUE',raising=False)
        yield False
        return
    # The HTTPS Workbench runs in a separate process. Exercise its actual
    # private queue with generated choices, without starting a model.
    from threading import Thread,Event
    from gabriel.identity import hermes_dispatch
    queue=tmp_path/"priorities"
    queue.mkdir(mode=0o700)
    monkeypatch.setenv('GABRIEL_HERMES_QUEUE',str(queue))
    monkeypatch.setenv('GABRIEL_DEVICE_QUEUE',str(queue))
    stop=Event()
    peer=request.node.callspec.params["peer_review"]
    def propose(model, menu, pairs, check):
        check()
        assert model == "fixture"
        if len(menu) == 2:
            assert menu in ([["authentication", [1]], ["file", [1]]], [["network", [1]], ["process", [1]]])
            assert pairs == [[0, 1, 1]]
            return dict(earlier=int(menu[0][0] == "network"),
                        later=int(menu[0][0] == "authentication"), binding=1, seconds=300)
        assert menu == [
            ["authentication", [1]],
            ["file", [1]],
            ["network", [1]],
            ["process", [1]],
        ]
        assert [0, 3, 1] in pairs
        if peer or request.node.callspec.params["purpose"]=="investigation":
            return dict(earlier=3,later=0,binding=1,seconds=900)
        return dict(earlier=0, later=3, binding=1, seconds=70)

    def revise(model,menu,plan,band,check):
        check()
        assert model=="fixture" and plan==dict(earlier=3,later=0,binding=1,seconds=900)
        assert band=="0–60"
        if peer:
            return "unresolved"
        return dict(earlier=0,later=3,binding=1,seconds=60)

    def transfer_choice(model, observations, check):
        check()
        assert model == "fixture"
        if observations.get("approval") == "approved":
            assert observations == dict(sender="sent", receiver="received", approval="approved", bytes="same")
            return "scope"
        if observations.get("approval") == "denied":
            assert observations == dict(sender="sent", receiver="received", approval="denied", bytes="same")
            return "escalate"
        assert observations == dict(sender="sent", receiver="received", approval="unknown", bytes="same")
        return "authority" if request.node.callspec.params["purpose"] == "investigation" else "scope"

    monkeypatch.setattr(hermes_dispatch.browser_delivery, "propose", transfer_choice)
    monkeypatch.setattr(hermes_dispatch.browser_timing,"revise",revise)

    monkeypatch.setattr(hermes_dispatch.browser_timing, "propose", propose)
    class Generated:
        model = "fixture"
        def choose(self,options,summary,check):
            check()
            return 0
    worker=Thread(target=hermes_dispatch.serve,args=(queue,Generated(),stop))
    def peer_service():
        while not stop.wait(0.02):
            for job in queue.glob("*.forensic"):
                reply=job.with_suffix(".advice")
                if not reply.exists():
                    assert hermes_dispatch.read(job)==dict(events=["A","B"],binding="account",band="0–60")
                    hermes_dispatch.publish(reply,0)
    specialist=Thread(target=peer_service)
    if peer:
        specialist.start()
    worker.start()
    try:
        yield True
    finally:
        stop.set()
        if peer:
            specialist.join(3)
            assert not specialist.is_alive()
        worker.join(3)
        assert not worker.is_alive()


@pytest.mark.parametrize("purpose",["investigation","performance_test"])
@pytest.mark.parametrize("include_trace,include_delivery,peer_review,distributed",[(False,False,False,False),(True,False,False,False),(False,True,False,False),(True,False,True,False),(False,False,False,True),(False,False,False,"siblings")])
def test_scoped_local_case_room(cases,tenant,generated_supervisor,server,context,payload,purpose,include_trace,include_delivery,peer_review,distributed):
    case=cases.create_case(tenant.token,'Generated case fixture',purpose=purpose)
    from testing.gabriel_identity.test_browser_gateway_integration import ORIGIN,call as extension_call
    cookie,csrf_token,_=connect(server)
    path='/cases/'+str(case['id'])+'/connect-tab'
    csrf={'csrf':csrf_token}
    siblings = distributed == "siblings"
    follow_audit = include_delivery and generated_supervisor and purpose == "investigation"
    count = 3 if follow_audit or siblings else 2
    transfer_refs = {}
    span_refs = {}
    peers=[]
    assert call(server,path+'/feed',cookie=cookie)[0]==403
    status,html,_=call(server,path,cookie=cookie)
    assert status==200 and 'id="auto-start" disabled' in html and 'id="auto-tabs"' in html
    assert ('data-view-memory="allowed"' in html)==(purpose=="investigation")
    for i in range(2):
        route='/additional' if i else '/start'
        fields=csrf if i else dict(csrf,extension_id=ORIGIN.rsplit('/',1)[1])
        code,html,_=call(server,path+route,fields,cookie=cookie)
        assert code==200
        ticket=re.search(r'<code>(gbc1_[A-Za-z0-9_-]{43})</code>',html)[1]
        tab=dict(context,extension_version='0.4.1',tab_id=7+i,document_id=str(uuid4()),
                 page_url=f'https://console-{i}.invalid/security')
        claim=dict(ticket=ticket,context=tab)
        assert extension_call(server,'workbench-offer',claim)[0]==200
        approval=dict(csrf,autonomous='local-32' if i else 'yes',picker_ticket=ticket)
        assert call(server,path+'/investigate',dict(approval,picker_ticket='bad'),cookie=cookie)[0]==403
        assert call(server,path+'/investigate',approval,cookie=cookie)[0]==303
        code,response,_=extension_call(server,'claim',claim)
        assert code==200
        info=response['result']
        assert info['local_investigation'] and info['discovery_enabled'] and not info['ai_review_enabled']
        assert info["view_memory_allowed"] is (purpose=="investigation")
        from testing.gabriel_identity.test_identity_integration import owner_connection
        with owner_connection(tenant.db) as conn:
            grant = conn.execute("SELECT discovery_views FROM gabriel_identity.browser_navigation_grants WHERE organization_id=%s AND lease_id=%s", (tenant.org,info["lease_id"])).fetchone()
            assert grant["discovery_views"] == (32 if i else 20)
        peers.append((tab,info['token']))
    def capture(index, *, delayed=False):
        tab,token=peers[index]
        text='\t\tHost\tAlert ID\tSeverity\tStatus\n\tfixture-01\tcase-91\t'+('Critical\tOpen\nFailed login: 7' if not index else 'High\tResolved\nMFA disabled')
        text+=('\n\t\tHost\tSeverity\tReachable\tMitigated\n\tfixture-01\tHigh\tYes\tNo'
               '\n\t\tHost\tCloud finding\tState\tAuthorized\n\tfixture-01\tPolicy drift\tPresent\tNo'
               if not index else
               '\n\t\tHost\tResponse check\tPassed\n\tfixture-01\tDependencies\tNo'
               '\n\t\tHost\tRecovery check\tResult\tBaseline\n\tfixture-01\tRestore\tFail\tStale')
        if delayed and follow_audit:
            text = text.split("\n\t\tHost\tCloud finding")[0]
        if distributed:
            parent="ad"*8 if index else "root"
            span="cd"*8 if index else "ad"*8
            text += "\n\t\tHost\tTraceId\tSpanId\tParentSpanId\tTimestamp\tCategory\tOutcome\tAccount"
            text += f'\n\tserver-{index}\t{"cb"*16}\t{span}\t{parent}\t2025-01-01T00:0{index}:00Z\tProcess\tObserved\taccount-{index}'
            if siblings and index:
                text = text.replace("Process\tObserved\taccount-1", "Network\tBlocked\taccount-1")
                text += f'\n\tserver-2\t{"cb"*16}\t{"ef"*8}\t{parent}\t2025-01-01T00:02:00Z\tNetwork\tSuccess\taccount-0'
        if siblings and not delayed:
            side = "receiver\treceived" if index else "sender\tsent"
            actor = "account-0" if purpose == "investigation" else "account-9"
            text += ("\n\t\tTimeGenerated\tHost\tTransfer ID\tObject ID\tDestination ID\tDestination scope\tRecord type\tOutcome\tBytes\tAccount\tTraceId"
                     f'\n\t2025-01-01T00:0{2+index}:00Z\tserver-2\tmove-93\tobject-61\tstore-04\texternal\t{side}\t800\t{actor}\t{"cb"*16}')
        if include_delivery:
            side = 'receiver\treceived' if index else 'sender\tsent'
            text += ('\n\t\tTimeGenerated\tHost\tTransfer ID\tObject ID\tDestination ID\tDestination scope\tRecord type\tOutcome\tBytes'
                     f'\n\t2025-01-01T00:0{index}:00Z\tfixture-01\tbatch-77\tpackage-96\tdepot-45\tinternal\t{side}\t180')
            if follow_audit and not delayed:
                text += "\n" + text.splitlines()[-1].replace("batch-77","batch-82")
        if include_trace:
            text += "\n\t\tHost\tTrace ID\tTimestamp\tCategory\tOutcome\tAccount"
            for minute,category in ([(1,"Process"),(4,"Network")] if index else [(2,"File"),(0,"Authentication")]):
                text += f'\n\tfixture-01\t{"ba"*16}\t2025-01-01T00:0{minute}:00Z\t{category}\tObserved\toperator-42'
        code,response,_=extension_call(server,'observe',dict(payload,content=text,context=tab,request_id=str(uuid4())),token)
        assert code==200
        if distributed:
            span_refs[index]=response["result"]["evidence_id"]
        if include_delivery:
            transfer_refs["Receiver" if index else "Sender"] = response["result"]["evidence_id"]
        returning = follow_audit and index == 0 and not delayed
        dest=tab['page_url'].replace('/security','/docs/view-quartz' if returning else '/alerts')
        def prepare(url):
            return extension_call(server,'navigation-prepare',dict(context=tab,request_id=str(uuid4()),destination_url=url),token)
        assert prepare(dest)[0]==403
        snapshot=dict(title='Generated alerts',headings=['Events'],links=[dest,dest+'?filter=all'],identification='page-reported, unverified',
            coverage='partial; visible top-frame links only')
        if returning:
            snapshot["link_roles"]=["identity_access","identity_access"]
        body=dict(context=tab,observation_id=response['result']['observation_id'],snapshot=snapshot)
        code,review,_=extension_call(server,'orientation-review',body,token)
        assert code==200 and review['result']['investigation_views']==[tab['page_url'],dest]
        if returning:
            assert review["result"]["candidate_roles"]=={dest:"identity_access"}
        assert "timing_test" not in str(review)
        if delayed:
            import os
            from pathlib import Path
            from gabriel.identity.hermes_dispatch import publish, read
            def plan():
                code, result, _ = extension_call(server, "navigation-plan", dict(context=tab), token)
                assert code == 200
                return result["result"]
            assert "pending_views" not in plan()
            if generated_supervisor:
                queue=Path(os.environ["GABRIEL_DEVICE_QUEUE"])
                job, = (p for p in queue.glob("*.specialist") if read(p)["role"]=="alert_triage")
                publish(job.with_suffix(".advice"), 1)
                assert plan()["pending_views"] == [dest]
        assert prepare(dest+'?filter=all')[0]==403
        assert prepare(tab['page_url'].replace('/security','/traffic'))[0]==403
        if returning:
            code,plan,_=extension_call(server,"navigation-plan",dict(context=tab),token)
            assert code==200 and dest in plan["result"]["pending_views"]
        code,intent,_=prepare(dest)
        assert code==200
        updated=dict(tab,page_url=dest,document_id=str(uuid4()))
        assert extension_call(server,'navigation-complete',dict(context=updated,intent_id=intent['result']['id']),token)[0]==200
        if returning:
            text = ("\t\tTimeGenerated\tHost\tTransfer ID\tObject ID\tDestination ID\tDestination scope\tRecord type\tOutcome\tBytes"
                    "\n\t2024-12-31T23:59:00Z\tfixture-01\tbatch-77\tpackage-96\tdepot-45\tinternal\tapproval\tdenied\t0")
            header,denied = text.splitlines()
            approved = denied.replace("batch-77","batch-82").replace("denied","approved")
            text = "\n".join([header,approved,denied])
            code,obs,_=extension_call(server,"observe",dict(payload,sequence=2,content=text,context=updated,request_id=str(uuid4())),token)
            assert code==200
            transfer_refs["Approval"]=obs["result"]["evidence_id"]
            code,answer,_=extension_call(server,"orientation-review",dict(context=updated,observation_id=obs["result"]["observation_id"],snapshot=dict(snapshot,links=[],link_roles=[])),token)
            assert code==200 and "transfer_inquiry" not in str(answer)
        if siblings and index == 0 and not delayed:
            if generated_supervisor and purpose == "investigation":
                import os
                from pathlib import Path
                from gabriel.identity.device_inquiries import PATH_MATCH
                from gabriel.identity.hermes_dispatch import publish, read
                queue = Path(os.environ["GABRIEL_DEVICE_QUEUE"])
                job, = (p for p in queue.glob("*.inquiry") if read(p)["observations"][0] == PATH_MATCH)
                publish(job.with_suffix(".advice"), dict(permission="unknown", comparison="receiptDestination"))
            item = "object-61" if generated_supervisor else "object-72"
            text = ("\t\tVerification source\tOrigin host\tTransfer ID\tTraceId\tAccount\tTimestamp\tObject ID"
                    f'\n\treceipt\tserver-2\tmove-93\t{"cb"*16}\taccount-0\t2025-01-01T00:04:00Z\t{item}')
            code,obs,_=extension_call(server,"observe",dict(payload,sequence=2,content=text,context=updated,request_id=str(uuid4())),token)
            assert code==200
            transfer_refs["comparison"]=obs["result"]["evidence_id"]
            code,answer,_=extension_call(server,"orientation-review",dict(context=updated,observation_id=obs["result"]["observation_id"],snapshot=dict(snapshot,links=[])),token)
            assert code==200 and "path_choices" not in str(answer)
        assert extension_call(server,'ai-review',{},token)[0]==403
    if follow_audit or siblings:
        capture(1)
        capture(0)
    else:
        with ThreadPoolExecutor(max_workers=2) as pool:list(pool.map(capture,range(2)))
    code,data,headers=call(server,path+'/feed',cookie=cookie)
    assert code==200 and 'fixture-01' not in data, headers.get('X-Gabriel-Test-Location')
    report=json.loads(data)['report']
    status,html,_=call(server,path,cookie=cookie)
    assert status==200 and 'id="local-room"' in html and 'Stop all case connections' in html
    assert report['revision']==count and len(report['roles'])==13
    assert len(report['alert_conflicts'])==1 and len(report['alert_conflicts'][0]['evidence'])==2
    assert 'case-91' not in data
    if include_trace:
        assert all(view['table_stats']['accepted']==5 for view in report['sources'])
        sequence,=report["incident_brief"]["sequences"]
        assert [step["category"] for step in sequence["steps"]]==["authentication","process","file","network"]
        assert "ba"*16 not in data
    else:
        assert all(view['table_stats']['accepted']==3+int(include_delivery)+int(bool(distributed))+int(follow_audit)+int(siblings)+int(siblings and view['evidence']==span_refs[1]) for view in report['sources'][:2])
        if follow_audit:
            assert report['sources'][2]['table_stats']['accepted']==2
            assert [x['state'] for x in report['authorization_checks']]==['denied','approved']
            assert [x['recommendation'] for x in report['deliveries']]==['escalate','scope']
            denied,approved=report['deliveries']
            assert denied['positions'][transfer_refs['Approval']]==[2]
            assert approved['positions'][transfer_refs['Approval']]==[1]
    for role in ('cloud_supply_chain','exposure_vulnerability','response_remediation','recovery_learning'):
        assert report['roles'][role]['skill']['executed']
    handoff=next(x for x in report['exchanges'] if x['sender']=='exposure_vulnerability')
    assert len(handoff['evidence'])==2 and 'Shared key' in handoff['reply']
    assert report['roles']['alert_triage']['skill']['executed']
    assert report['roles']['identity_access']['priority']=='urgent_review'
    assert report['correlations'][0]['distinct_sites']==2
    assert 'resolved' in report['correlations'][0]['challenge']
    assert report['exchanges'] and report['model_used'] is generated_supervisor
    if generated_supervisor:
        assert all(not s['routing']['supervision']['prior'] for s in report['sources'])
    assert call(server,path+'/stop',csrf,cookie=cookie)[0]==303
    assert call(server,path+'/feed',cookie=cookie)[0]==403
    for tab,token in peers:
        assert extension_call(server,'heartbeat',dict(context=tab),token)[0]==403
    history=path.removesuffix('/connect-tab')+'/browser-reviews'
    code,index,_=call(server,history,cookie=cookie)
    assert code==200 and f'{count} recorded views' in index, index[:180]
    link=re.search(history+r'/[a-f0-9-]{36}',index)[0]
    code,review,headers=call(server,link,cookie=cookie)
    assert code==200 and f'{count} views selected' in review, headers.get('X-Gabriel-Test-Location')
    assert 'fixture-01' not in review and 'case-91' not in review
    assert 'same device and alert ID' in review
    assert 'Investigation summary' in review and 'Prompt review' in review
    assert link+'/report' in review
    code,download,headers=call(server,link+'/report',cookie=cookie)
    assert code==200 and 'attachment' in headers['Content-Disposition']
    assert 'Prompt review' in download and 'Specialist coverage' in download
    assert all(source['evidence'] in download for source in report['sources'])
    assert not any(secret in download for secret in ('fixture-01','case-91','ba'*16))
    if include_trace:
        assert 'Host 1' in download and 'trace identifier' in download
        for surface in (data, review, download):
            seconds=60 if peer_review or purpose=="investigation" else 70
            assert (f"Gabriel tested authentication before process within {seconds} seconds" in surface) is generated_supervisor
            if generated_supervisor and peer_review:
                assert "Digital forensics proposed a separate check" in surface
                assert report["timing_checks"][1]["reviewer"]=="dfir_evidence"
            if generated_supervisor and (peer_review or purpose=="investigation"):
                assert "Gabriel tested process before authentication within 900 seconds" in surface
                assert "Follow-up after an unsupported prediction" in surface
                assert [x["result"] for x in report["timing_checks"]]==["unsupported","observed"]
            assert "operator-42" not in surface and "timing_test" not in surface
    if distributed:
        trace,=report["traces"]
        assert trace["state"]==("mixed_outcomes" if siblings else "identity_change")
        assert [step["evidence"] for step in trace["steps"]]==[[span_refs[0]],[span_refs[1]]] + ([[span_refs[1]]] if siblings else [])
        if siblings:
            lead = report["deliveries"][0].get("trace_lead")
            if purpose == "investigation":
                assert lead["steps"] == [1,3] and set(lead["evidence"]) == set(span_refs.values())
                check, = report["deliveries"][0]["field_checks"]
                assert check["state"] == ("field_match" if generated_supervisor else "conflict")
                assert check["evidence"] == [span_refs[0],transfer_refs["comparison"]]
            else:
                assert lead is None
            for surface in (json.dumps(report, ensure_ascii=False),review,download):
                assert "path_choices" not in surface
                assert ("Does the independent receipt show the same destination as the sender record?" in surface) is (generated_supervisor and purpose == "investigation")
                assert "Successful steps 3" in surface and "account change from step 1 to step 2" in surface
                assert "server-2" not in surface and "ef"*8 not in surface
                assert "matching delivery (external scope)" in surface
                detail = "reported value matches" if generated_supervisor else "reported value differs"
                assert (detail in surface) is (purpose=="investigation")
                assert "object-72" not in surface
                assert ("Trace 1, path 1 → 3" in surface) is (purpose == "investigation")
                assert not any(x in surface for x in ("move-93", "object-61", "store-04", "account-9"))
        for surface in (data,review,download):
            assert "2. from step 1" in surface
            assert all(raw not in surface for raw in ("cb"*16,"ad"*8,"cd"*8,"server-0","server-1","account-0","account-1"))
        for i in range(2):
            step=next(line for line in download.splitlines() if line.startswith(f"  {i+1}. "))
            number=re.search(r"\[(\d+)\]$",step)[1]
            assert f"\n[{number}] {span_refs[i]} · captured" in download
    if include_delivery:
        assert report["deliveries"][0]["state"] == "reported_delivery"
        for surface in (data,review,download):
            assert "matching delivery (internal scope)" in surface
            assert ("Local model recommendation" in surface) is generated_supervisor
            assert ("Model disagreement" in surface) is (generated_supervisor and purpose == "performance_test")
            assert "transfer_review" not in surface and "transfer_inquiry" not in surface
            if surface == data:
                assert bool(report["authorization_checks"]) is follow_audit
            else:
                assert ("Identity follow-up" in surface) is follow_audit
                if follow_audit:
                    assert "Validated transfer records 2" in surface and "batch-82" not in surface
                    assert "Transfer 2" in surface and "approved authorization" in surface
            assert all(x not in surface for x in ("batch-77","package-96","depot-45"))
        for side, ref in transfer_refs.items():
            number = re.search(rf"  {side} \[(\d+)\]", download)[1]
            assert f"\n[{number}] {ref} · captured" in download
            assert report["deliveries"][0]["sides"][side.lower()] == [ref]
    assert call(server,link+'/report',csrf,cookie=cookie)[0]==403
    if include_trace:
        assert "ba"*16 not in review and 'Same host and trace identifier' in review
        for step in sequence["steps"]:
            assert step["time"] in review
    for source in report['sources']:
        assert '/evidence/'+source['evidence'] in review
    assert call(server,history+'/'+str(uuid4()),cookie=cookie)[0]==403
    assert call(server,link,csrf,cookie=cookie)[0]==403
    assert call(server,path+'/feed',cookie=cookie)[0]==403
    other=cases.create_case(tenant.token,'Unrelated generated case')
    assert call(server,link.replace(str(case['id']),str(other['id'])),cookie=cookie)[0]==403
    assert call(server,link.replace(str(case['id']),str(other['id']))+'/report',cookie=cookie)[0]==403
    # Matching a label is insufficient without the gateway's audit binding.
    cases.acquire(tenant.token,case['id'],uuid4(),'{}','Local browser review / '+link.rsplit('/',1)[1],approved=True)
    assert f'{count} views selected' in call(server,link,cookie=cookie)[1]
    if siblings and purpose == "investigation":
        from gabriel.identity.browser_review import previous_gaps
        from gabriel.identity.browser_navigation import BrowserNavigationService
        from gabriel.identity.service import connection
        pending = []
        with connection(cases._dsn) as conn:
            actor = cases._human(conn, tenant.token, content=True)
            browser = BrowserNavigationService(tenant.db.app, cases.store)
            comparisons = []
            previous_gaps(browser, conn, actor, case["id"], str(uuid4()), pending=pending, comparisons=comparisons)
        assert "dfir_evidence" in pending
        assert comparisons == (["receiptDestination"] if generated_supervisor else [])
    # A fresh approval can use verified prior gaps for prioritization only.
    # No previous lease, source, or finding can become current evidence.
    code,html,_=call(server,path+'/start',dict(csrf,extension_id=ORIGIN.rsplit('/',1)[1]),cookie=cookie)
    assert code==200
    ticket=re.search(r'<code>(gbc1_[A-Za-z0-9_-]{43})</code>',html)[1]
    tab=dict(context,extension_version='0.4.1',tab_id=15,document_id=str(uuid4()),
             page_url='https://generated-next.invalid/security')
    claim=dict(ticket=ticket,context=tab)
    assert extension_call(server,'workbench-offer',claim)[0]==200
    assert call(server,path+'/investigate',dict(csrf,autonomous='yes',picker_ticket=ticket),cookie=cookie)[0]==303
    code,response,_=extension_call(server,'claim',claim)
    assert code==200
    peers[:]=[(tab,response['result']['token'])]
    capture(0, delayed=True)
    missing={role for role,item in report['roles'].items() if not item['skill']['executed']}
    assert missing
    code,data,_=call(server,path+'/feed',cookie=cookie)
    assert code==200
    fresh=json.loads(data)['report']
    decision=fresh['sources'][0]['routing'].get('supervision')
    if generated_supervisor:
        assert set(decision['prior'])==(missing if purpose=='investigation' else set())
        assert decision.get("pending",[])==(["alert_triage"] if purpose=="investigation" else [])
    else:
        assert decision is None
    assert fresh['model_used'] is generated_supervisor and fresh['revision']==1 and not fresh['alert_conflicts']
    assert not fresh['roles']['recovery_learning']['skill']['executed']
    assert all(s['evidence'] not in data for s in report['sources'])
    assert call(server,path+'/stop',csrf,cookie=cookie)[0]==303
    assert call(server,path+'/feed',cookie=cookie)[0]==403
    index=call(server,history,cookie=cookie)[1]
    recent=next(href for href in re.findall(history+r'/[a-f0-9-]{36}',index) if href!=link)
    saved=call(server,recent,cookie=cookie)[1]
    assert ('Gabriel · Alert Triage' in saved) is generated_supervisor and 'Hermes' not in saved
    if follow_audit:
        from gabriel.identity.browser_review import previous_gaps
        from gabriel.identity.service import connection
        pending = []
        with connection(cases._dsn) as conn:
            actor = cases._human(conn, tenant.token, content=True)
            from gabriel.identity.browser_navigation import BrowserNavigationService
            browser = BrowserNavigationService(tenant.db.app, cases.store)
            gaps = previous_gaps(browser, conn, actor, case["id"], str(uuid4()), pending=pending)
        assert "cloud_supply_chain" in gaps and "cloud_supply_chain" in pending
        assert "alert_triage" not in pending
    from testing.gabriel_identity.test_cases_integration import row_and_file
    _,artifact=row_and_file(tenant,cases,dict(id=report['sources'][0]['evidence']))
    artifact.chmod(0o600)
    artifact.write_bytes(b'generated damaged record')
    code,blocked,_=call(server,link,cookie=cookie)
    assert code==200 and 'Review unavailable' in blocked and 'primary skills ran' not in blocked
    assert call(server,link+'/report',cookie=cookie)[0]==403


def test_imported_hunt_review(cases,tenant,server):
    from testing.gabriel_identity.test_hunt_session import Hunt,fixture
    cookie,csrf,_=connect(server)
    case=cases.create_case(tenant.token,'Generated hunt',purpose='performance_test')
    other=cases.create_case(tenant.token,'Other generated case')
    path='/cases/'+str(case['id'])+'/hunt-reviews'
    second='/cases/'+str(other['id'])+'/hunt-reviews'
    assert path in call(server,path.rsplit('/',1)[0],cookie=cookie)[1]
    assert 'Import a saved hunt' in call(server,path,cookie=cookie)[1]
    h=Hunt(['lineage'])
    while p:=h.plan():
        table=fixture(p)
        if p['stage']=='inventory':
            table[1][p['columns'].index('stream')]='<script>test()</script>'
        h.accept(table)
    data=dict(version="aggregate-review-v1",run=uuid4().hex,case=str(case['id']),
              purpose='performance_test',receipts=h.receipts)
    fields=dict(csrf=csrf,confirm='yes',content=json.dumps(data))
    for bad in [dict(fields,confirm='no'),dict(fields,csrf='wrong'),
                dict(fields,content=json.dumps(dict(data,purpose='investigation'))),
                dict(fields,content=fields['content'].replace('unit-01','unit-99')),
                dict(fields,content=json.dumps(dict(data,assessment='safe'))),
                dict(fields,content='{"run":"bad",'+fields['content'][1:])]:
        assert call(server,path,bad,cookie=cookie)[0]==403
    assert call(server,second,fields,cookie=cookie)[0]==403
    status,_,headers=call(server,path,fields,cookie=cookie)
    assert status==303
    link=headers['Location']
    assert call(server,path,fields,cookie=cookie)[2]['Location']==link
    assert link in call(server,path,cookie=cookie)[1]
    assert call(server,link.replace(path,second),cookie=cookie)[0]==403
    status,page,_=call(server,link,cookie=cookie)
    assert status==200 and 'Offline replay' in page and 'Evidence and custody' in page
    assert 'Source authenticity' in page and 'Hermes' not in page
    assert '<script>test()' not in page and '&lt;script&gt;' in page
    from gabriel.identity.browser_review import previous_gaps
    from gabriel.identity.service import connection
    def prior(target):
        with connection(cases._dsn) as conn:
            p=cases._human(conn,tenant.token,content=True)
            return previous_gaps(cases,conn,p,target['id'],str(uuid4()))
    assert not prior(case) and not prior(other)
    from tooling.scripts.gabriel_hunt_archive import encode_bundle
    continuation = encode_bundle(h.receipts, data["case"], data["purpose"], uuid4().hex, inherited=2)
    for bad_count in (0, True, len(h.receipts)+1):
        bad = dict(json.loads(continuation), inherited=bad_count)
        assert call(server,path,dict(fields,content=json.dumps(bad)),cookie=cookie)[0]==403
    status,_,headers=call(server,path,dict(fields,content=continuation),cookie=cookie)
    assert status==303 and headers["Location"]!=link
    assert "2 previously verified tables" in call(server,headers["Location"],cookie=cookie)[1]
    assert "2 previously verified tables" not in call(server,link,cookie=cookie)[1]
    assert call(server,path,dict(fields,content=continuation),cookie=cookie)[2]["Location"]==headers["Location"]
    packed=[]
    for q in data['receipts']:
        keys=sorted(q['rows'][0]) if q['rows'] else []
        packed.append(dict(q,columns=keys,rows=[[r[k] for k in keys] for r in q['rows']]))
    imported=dict(data,run=uuid4().hex,case=str(other['id']),purpose='investigation',
                  version='aggregate-review-v2',receipts=packed)
    status,_,headers=call(server,second,dict(fields,content=json.dumps(imported)),cookie=cookie)
    assert status==303
    status,html,_=call(server,headers['Location'],cookie=cookie)
    assert status==200 and 'Offline replay' in html and '&lt;script&gt;' in html
    packed[0]['rows'][0][0]='altered'
    assert call(server,second,dict(fields,content=json.dumps(imported)),cookie=cookie)[0]==403
    missing={role for role,item in h.report()['roles'].items()
             if not any(s['executed'] and s['evidence'] for s in [item['skill'],*item['additional_skills']])}
    assert missing and set(prior(other))==missing
    assert not prior(case)


@pytest.fixture
def identity_queue(tmp_path, monkeypatch, request):
    """A generated disagreement must survive a database replay after Stop."""
    from threading import Event, Thread
    from gabriel.identity import hermes_dispatch
    if not request.param:
        monkeypatch.delenv("GABRIEL_HERMES_QUEUE", raising=False)
        yield False
        return

    class Reviewer:
        model = "fixture"

        def choose(self, options, summary, check):
            check()
            if "Check clock precision against timestamped original records" in summary:
                raise RuntimeError("Generated reviewer unavailable on resume")
            return 0

    def review(model, values, check):
        check()
        return dict(values, recommendation="verify", question="source clocks")

    queue=tmp_path/"token-review"
    queue.mkdir(mode=0o700)
    monkeypatch.setenv("GABRIEL_HERMES_QUEUE",str(queue))
    monkeypatch.setattr(hermes_dispatch.token_review,"propose",review)
    monkeypatch.setattr(hermes_dispatch.browser_timing,"propose",lambda *args: None)
    stop=Event()
    thread=Thread(target=hermes_dispatch.serve,args=(queue,Reviewer(),stop))
    thread.start()
    try:
        yield True
    finally:
        stop.set()
        thread.join(5)
        assert not thread.is_alive()


@pytest.mark.parametrize("provisional,token_case,identity_queue", [
    (False,False,False),(True,False,False),(False,True,False),(False,True,True)
], indirect=["identity_queue"])
def test_extended_room_reaches_twenty_first_view_and_replays_table(
    cases, tenant, identity_queue, server, context, payload, provisional, token_case
):
    """Walk one approved link at a time via the actual HTTPS gateway."""
    from testing.gabriel_identity.test_browser_gateway_integration import (
        ORIGIN,
        call as extension_call,
    )

    case = cases.create_case(tenant.token, "Generated long review")
    cookie, csrf, _ = connect(server)
    path = f"/cases/{case['id']}/connect-tab"
    code, html, _ = call(
        server,
        path + "/start",
        dict(csrf=csrf, extension_id=ORIGIN.rsplit("/", 1)[1]),
        cookie=cookie,
    )
    assert code == 200
    ticket = re.search(r"<code>(gbc1_[A-Za-z0-9_-]{43})</code>", html)[1]
    origin = "https://depth.invalid/"
    tab = dict(context, extension_version="0.4.1", page_url=origin + "overview")
    claim = dict(ticket=ticket, context=tab)
    assert extension_call(server, "workbench-offer", claim)[0] == 200
    approval = dict(csrf=csrf, autonomous="local-32", picker_ticket=ticket)
    assert call(server, path + "/investigate", approval, cookie=cookie)[0] == 303
    code, info, _ = extension_call(server, "claim", claim)
    assert code == 200
    token = info["result"]["token"]

    def request(operation, /, **data):
        status, response, _ = extension_call(server, operation, data, token)
        assert status == 200, (operation, number, status)
        return response["result"]

    trace = uuid4().hex
    table = (
        "\t\tHost\tTrace ID\tTimestamp\tCategory\tOutcome\tAccount"
        f"\n\tnode-07\t{trace}\t2025-01-01T00:03:00Z\tNetwork\tBlocked\tstaff-35"
        f"\n\tnode-07\t{trace}\t2025-01-01T00:01:00Z\tProcess\tObserved\tstaff-35"
    )
    if provisional:
        table = table.replace("Category", "Field12").replace("Outcome", "Col3")
        table += f"\n\tnode-07\t{uuid4().hex}\t2025-01-01T00:02:00Z\tFile\tObserved\tstaff-35"
    views = {21: table}
    if token_case:
        header = "\t\tEntity ID\tEvent time\tToken ID\tState\tOutcome\tAudience"
        views[2] = header + f"\n\tstaff-35\t2025-01-01T00:08:00Z\t{trace}\tunknown\tsuccess\texpected"
        views[20] = header + f"\n\tstaff-35\t2025-01-01T00:06:00Z\t{trace}\trevoked\tunknown\texpected"
    for number in range(1, 22):
        observation = request(
            "observe",
            **dict(
                payload,
                sequence=number,
                context=tab,
                request_id=str(uuid4()),
                content=views.get(number, f"Inventory view {number}"),
            ),
        )
        dest = origin + "docs/view-" + str(number)
        snapshot = dict(
            title="Inventory",
            headings=["Summary"],
            links=[dest] if number < 21 else [],
            identification="page-reported, unverified",
            coverage="partial; visible top-frame links only",
        )
        result = request(
            "orientation-review",
            context=tab,
            snapshot=snapshot,
            observation_id=observation["observation_id"],
        )
        if number == 21:
            break
        assert dest in result["investigation_views"]
        intent = request(
            "navigation-prepare",
            context=tab,
            request_id=str(uuid4()),
            destination_url=dest,
        )
        tab = dict(tab, page_url=dest, document_id=str(uuid4()))
        request("navigation-complete", context=tab, intent_id=intent["id"])
    code, data, _ = call(server, path + "/feed", cookie=cookie)
    assert code == 200
    report = json.loads(data)["report"]
    assert report["revision"] == 21
    if token_case:
        assert report["incident_brief"]["action"] == "Prompt review"
        assert report["token_reviews"][0]["code"] == "after"
        assert "identity_assessments" not in data
        if identity_queue:
            assert report["token_reviews"][0]["agreement"] is False
    (group,) = report["incident_brief"]["sequences"]
    assert bool(group.get("inferred")) == provisional
    assert group["single_tab"] and [s["category"] for s in group["steps"]] == [
        "process",
        "network",
    ]
    assert call(server, path + "/stop", dict(csrf=csrf), cookie=cookie)[0] == 303
    assert call(server, path + "/feed", cookie=cookie)[0] == 403
    history = f"/cases/{case['id']}/browser-reviews"
    index = call(server, history, cookie=cookie)[1]
    link = re.search(history + r"/[a-f0-9-]{36}", index)[0]
    code, text, _ = call(server, link + "/report", cookie=cookie)
    label = "Provisional table rows" if provisional else "Validated activity rows"
    assert code == 200 and "One tab only" in text and label + " 2" in text
    assert label + " 3" not in text
    if provisional:
        assert "Verify field mapping" in text and "Inferred columns" in text
    if token_case:
        assert "Token history" in text and "Success followed reported revocation" in text
        assert "Status revoked · outcome unknown · audience expected [20]" in text
        assert "Status unknown · outcome success · audience expected [2]" in text
        review = call(server, link, cookie=cookie)[1]
        assert "Token history" in review and trace not in review
        for surface in (review,text):
            assert ("model and evidence checks disagree" in surface) is identity_queue
            assert "Prompt review" in surface
    assert trace not in text and "staff-35" not in text

    from gabriel.identity.browser_review import previous_gaps
    from gabriel.identity.browser_navigation import BrowserNavigationService
    from gabriel.identity.service import connection

    pending, comparisons = [], []
    with connection(cases._dsn) as conn:
        actor = cases._human(conn, tenant.token, content=True)
        browser = BrowserNavigationService(tenant.db.app, cases.store)
        previous_gaps(browser, conn, actor, case["id"], str(uuid4()),
                      pending=pending, comparisons=comparisons)
    if provisional:
        assert {"dfir_evidence", "telemetry_health", "threat_hunting"} <= set(pending)
        assert set(comparisons) == {"activitySchema", "activityRecord", "activityLog"}
    elif identity_queue:
        assert comparisons == ["sourceClocks"] and "dfir_evidence" in pending
        # A fresh permission and tab must independently rediscover a suitable route.
        code, html, _ = call(server, path + "/start",
            dict(csrf=csrf, extension_id=ORIGIN.rsplit("/", 1)[1]), cookie=cookie)
        assert code == 200
        ticket = re.search(r"<code>(gbc1_[A-Za-z0-9_-]{43})</code>", html)[1]
        root = "https://second.invalid/"
        tab = dict(context, extension_version="0.4.1", document_id=str(uuid4()),
                   tab_id=88, page_url=root + "overview")
        claim = dict(ticket=ticket, context=tab)
        assert extension_call(server, "workbench-offer", claim)[0] == 200
        approval = dict(csrf=csrf, autonomous="yes", picker_ticket=ticket)
        assert call(server, path + "/investigate", approval, cookie=cookie)[0] == 303
        code, info, _ = extension_call(server, "claim", claim)
        assert code == 200 and info["result"]["view_memory_allowed"]
        token = info["result"]["token"]
        fresh = request("observe", **dict(payload, sequence=1, context=tab,
                        request_id=str(uuid4()), content="Overview"))
        snapshot = dict(title="Records", headings=[], links=[root + "logs", root + "evidence"],
                        identification="page-reported, unverified",
                        coverage="partial; visible top-frame links only")
        result = request("orientation-review", context=tab, snapshot=snapshot,
                         observation_id=fresh["observation_id"])
        assert result.get("supervision", {}).get("resume_check") == "sourceClocks", result.get("supervision")
        assert result["investigation_views"] == [root + "overview", root + "evidence", root + "logs"], result["supervision"]
        code, data, _ = call(server, path + "/feed", cookie=cookie)
        assert code == 200 and trace not in data
        resumed = json.loads(data)["report"]
        plan = resumed["sources"][0]["routing"]["supervision"]
        assert plan["lead"] is None and not resumed["model_used"]
        assert plan["resume_check"] == "sourceClocks"
        assert "clock precision" in plan["resume_question"]
        assert not resumed["token_reviews"] and not resumed["incident_brief"]
        assert call(server, path + "/stop", dict(csrf=csrf), cookie=cookie)[0] == 303
    else:
        assert not comparisons


def test_linked_access_survives_stop(cases, tenant, server, context, payload):

    case = cases.create_case(tenant.token, "Generated access review")
    cookie, csrf, _ = connect(server)
    base = f"/cases/{case['id']}"
    path = base + "/connect-tab"
    key = uuid4().hex

    def transfer(minute, side, state, size, headers="", values=""):
        return (
            "\t\tTimeGenerated\tOrigin host\tTransfer ID\tObject ID\tDestination ID"
            "\tDestination scope\tRecord type\tResult\tBytes\tAccountName"
            f"{headers}\n\t2025-01-01T00:0{minute}:00Z\tnode-52\tjob-08\titem-112"
            f"\tstore-45\texternal\t{side}\t{state}\t{size}\tactor-19{values}"
        )

    texts = [
        transfer(4, "receiver", "received", 120),
        transfer(3, "sender", "sent", 120, "\tToken ID\tToken subject ID", f"\t{key}\tuser-78"),
        transfer(2, "approval", "approved", 0)
        + "\n\t\tEntity ID\tEvent time\tToken ID\tState\tOutcome\tAudience"
        + f"\n\tuser-78\t2025-01-01T00:03:00Z\t{key}\tunknown\tsuccess\texpected"
        + f"\n\tuser-78\t2025-01-01T00:01:00Z\t{key}\trevoked\tunknown\texpected",
    ]
    report = capture_review_tabs(server, context, payload, path, cookie, csrf, texts)
    link = report["deliveries"][0]["identity_link"]
    assert link["state"] == "urgent" and len(link["timeline"]) == 5
    assert len(link["evidence"]) == 3
    assert call(server, path + "/stop", dict(csrf=csrf), cookie=cookie)[0] == 303
    assert call(server, path + "/feed", cookie=cookie)[0] == 403
    history = base + "/browser-reviews"
    index = call(server, history, cookie=cookie)[1]
    saved = re.search(history + r"/[a-f0-9-]{36}", index)[0]
    for suffix in ("", "/report"):
        code, output, _ = call(server, saved + suffix, cookie=cookie)
        assert code == 200 and "Token and delivery review" in output
        assert "Prompt review" in output and key not in output and "user-78" not in output
    assert "Sender · sent [2]" in output and "Receiver · received [1]" in output
    assert "Approval · approved [3]" in output


@pytest.fixture
def referral_queue(tmp_path, monkeypatch):
    queue = tmp_path / "referrals"
    queue.mkdir(mode=0o700)
    monkeypatch.setenv("GABRIEL_DEVICE_QUEUE", str(queue))
    return queue


@pytest.mark.parametrize("identity_queue", [True], indirect=True)
@pytest.mark.parametrize("purpose", ["investigation", "performance_test"])
def test_resume_verified_referral_after_stop(
    cases, tenant, identity_queue, referral_queue, server, context, payload, purpose
):
    from gabriel.identity import device_review
    from testing.gabriel_identity.test_browser_gateway_integration import ORIGIN, call as extension_call

    case = cases.create_case(tenant.token, "Generated referral", purpose=purpose)
    cookie, csrf, _ = connect(server)
    path = f"/cases/{case['id']}/connect-tab"

    def capture(run, index, content, links):
        fields = dict(csrf=csrf)
        if not index:
            fields["extension_id"] = ORIGIN.rsplit("/", 1)[1]
        code, html, _ = call(server, path + ("/additional" if index else "/start"), fields, cookie=cookie)
        assert code == 200
        ticket = re.search(r"<code>(gbc1_[A-Za-z0-9_-]{43})</code>", html)[1]
        root = f"https://desk-{run}-{index}.invalid/"
        tab = dict(context, extension_version="0.4.1", document_id=str(uuid4()),
                   tab_id=40+run*4+index, page_url=root+"overview")
        claim = dict(ticket=ticket, context=tab)
        assert extension_call(server, "workbench-offer", claim)[0] == 200
        approval = dict(csrf=csrf, autonomous="yes", picker_ticket=ticket)
        assert call(server, path+"/investigate", approval, cookie=cookie)[0] == 303
        code, info, _ = extension_call(server, "claim", claim)
        assert code == 200
        token = info["result"]["token"]
        code, obs, _ = extension_call(server, "observe", dict(
            payload, sequence=1, context=tab, request_id=str(uuid4()), content=content), token)
        assert code == 200
        snapshot = dict(title="Inventory", headings=[], links=[root+x for x in links],
                        identification="page-reported, unverified",
                        coverage="partial; visible top-frame links only")
        code, reply, _ = extension_call(server, "orientation-review", dict(
            context=tab, snapshot=snapshot, observation_id=obs["result"]["observation_id"]), token)
        assert code == 200 and "referral_basis" not in str(reply)
        return reply["result"]

    alert = "\t\tHost\tAlert ID\tSeverity\tState\n\tstation-41\talarm-301\thigh\topen"
    first = capture(0, 0, alert, [])
    job = next(p for p in referral_queue.glob("*.specialist")
               if device_review.read(p)["role"] == "alert_triage")
    device_review.publish(job.with_suffix(".advice"), 0)
    start = capture(0, 1, "Inventory", ["assets"])
    assert start["supervision"]["specialist_question"]["recipient"] == "exposure_vulnerability"
    assert call(server, path+"/stop", dict(csrf=csrf), cookie=cookie)[0] == 303
    assert call(server, path+"/feed", cookie=cookie)[0] == 403

    # No fresh reviewer answer. Only a verified question can change this order.
    capture(1, 0, alert, [])
    result = capture(1, 1, "Inventory", ["audit", "assets"])
    enabled = purpose == "investigation"
    assert bool(result["supervision"].get("resumed_referral")) == enabled
    if enabled:
        assert result["investigation_views"][1].endswith("/assets")
    code, data, _ = call(server, path+"/feed", cookie=cookie)
    assert code == 200 and first["evidence_id"] not in data and "referral_basis" not in data
    assert call(server, path+"/stop", dict(csrf=csrf), cookie=cookie)[0] == 303

def capture_review_tabs(server, context, payload, path, cookie, csrf, texts, *, run=0, visits=None, source=None, menu=None):
    from testing.gabriel_identity.test_browser_gateway_integration import ORIGIN, call as extension_call
    for i, text in enumerate(texts):
        fields = dict(csrf=csrf)
        if not i:
            fields["extension_id"] = ORIGIN.rsplit("/", 1)[1]
        route = "/additional" if i else "/start"
        code, html, _ = call(server, path + route, fields, cookie=cookie)
        assert code == 200
        ticket = re.search(r"<code>(gbc1_[A-Za-z0-9_-]{43})</code>", html)[1]
        tab = dict(context, extension_version="0.4.1", tab_id=7+i+run*10, document_id=str(uuid4()),
                   page_url=source or f"https://console-{run}-{i}.invalid/security")
        claim = dict(ticket=ticket, context=tab)
        assert extension_call(server, "workbench-offer", claim)[0] == 200
        approval = dict(csrf=csrf, autonomous="yes", picker_ticket=ticket)
        assert call(server, path + "/investigate", approval, cookie=cookie)[0] == 303
        code, response, _ = extension_call(server, "claim", claim)
        assert code == 200
        token = response["result"]["token"]
        observation = dict(payload, sequence=1, context=tab, request_id=str(uuid4()), content=text)
        code, obs, _ = extension_call(server, "observe", observation, token)
        assert code == 200
        links = menu if menu is not None else [f"https://console-{run}-{i}.invalid/{page}" for page in ("backups", "audit")]
        snap = dict(title="Inventory", headings=["Summary"], links=links if visits is not None else [],
                    identification="page-reported, unverified",
                    coverage="partial; visible top-frame links only")
        body = dict(context=tab, snapshot=snap, observation_id=obs["result"]["observation_id"])
        status, reply, _ = extension_call(server, "orientation-review", body, token)
        assert status == 200 and "operation_positions" not in str(reply)
        if visits is not None:
            visits.append(reply["result"]["investigation_views"])

    code, data, _ = call(server, path + "/feed", cookie=cookie)
    assert code == 200
    report = json.loads(data)["report"]
    return report


@pytest.mark.parametrize("identity_queue", [True], indirect=True)
def test_operation_opinion_survives_stop(cases, tenant, identity_queue, server, context, payload):
    from testing.gabriel_identity.test_browser_sequences import operation, row

    case = cases.create_case(tenant.token, "Generated operation review")
    cookie, csrf, _ = connect(server)
    base = f"/cases/{case['id']}"
    path = base + "/connect-tab"
    texts = [operation(), row("Logon", 1, outcome="Blocked"), operation(decision="No")]
    report = capture_review_tabs(server, context, payload, path, cookie, csrf, texts)
    assert report["model_used"] and report["incident_brief"]["action"] == "Prompt review"
    (check,) = report["incident_brief"]["sequences"][0]["outcome_checks"]
    assert check["model_action"] == "verify" and not check["agreement"]
    assert len(check["evidence"]) == 3
    assert "operation_assessments" not in json.dumps(report)
    assert call(server, path + "/stop", dict(csrf=csrf), cookie=cookie)[0] == 303
    assert call(server, path + "/feed", cookie=cookie)[0] == 403
    history = base + "/browser-reviews"
    index = call(server, history, cookie=cookie)[1]
    saved = re.search(history + r"/[a-f0-9-]{36}", index)[0]
    for suffix in ("", "/report"):
        code, output, _ = call(server, saved + suffix, cookie=cookie)
        assert code == 200 and "Model disagreement" in output and "Prompt review" in output
        assert "op-AZ841" not in output and "staff-08" not in output
    assert "[1, 2, 3]" in output


@pytest.mark.parametrize("purpose", ["investigation", "performance_test"])
def test_resume_exact_operation_after_stop(cases, tenant, server, context, payload, purpose, monkeypatch):
    from testing.gabriel_identity.test_browser_sequences import operation, row

    monkeypatch.delenv("GABRIEL_HERMES_QUEUE", raising=False)
    case = cases.create_case(tenant.token, "Generated authorization follow-up", purpose=purpose)
    cookie, csrf, _ = connect(server)
    base = f"/cases/{case['id']}"
    path = base + "/connect-tab"

    def run(number, texts):
        visits = []
        report = capture_review_tabs(server, context, payload, path, cookie, csrf, texts,
                                     run=number, visits=visits)
        assert "operation_positions" not in json.dumps(report)
        assert call(server, path + "/stop", dict(csrf=csrf), cookie=cookie)[0] == 303
        assert call(server, path + "/feed", cookie=cookie)[0] == 403
        return report, visits

    first, _ = run(0, [row("Logon", 1, outcome="Blocked"), operation()])
    old = first["incident_brief"]["evidence"]
    assert len(old) == 2
    unrelated, _ = run(1, [operation(key="op-az841")])
    assert not unrelated["incident_brief"]
    current, views = run(2, [operation()])
    assert not any(ref in json.dumps(current) for ref in old)
    assert bool(current["incident_brief"]) == (purpose == "investigation")
    if purpose == "investigation":
        assert current["incident_brief"]["action"] == "Verify operation authorization"
        assert views[0][1].endswith("/audit")
        assert len(current["incident_brief"]["evidence"]) == 1
    answered, _ = run(3, [operation(), operation(decision="No")])
    assert answered["incident_brief"]["action"] == "Prompt review"
    assert len(answered["incident_brief"]["evidence"]) == 2
    assert not any(ref in json.dumps(answered) for ref in old)
    history = base + "/browser-reviews"
    index = call(server, history, cookie=cookie)[1]
    saved = re.search(history + r"/[a-f0-9-]{36}", index)[0]
    code, text, _ = call(server, saved + "/report", cookie=cookie)
    assert code == 200 and "Prompt review" in text and "[1, 2]" in text
    assert "blocked at" not in text and "op-AZ841" not in text
    final, _ = run(4, [operation()])
    assert not final["incident_brief"]


@pytest.mark.parametrize("match", [True, False])
def test_operation_chain_survives_stop(cases, tenant, server, context, payload, match):
    from testing.gabriel_browser.operation_chain import observations

    case = cases.create_case(tenant.token, "Generated activity and delivery")
    cookie, csrf, _ = connect(server)
    base = f"/cases/{case['id']}"
    path = base + "/connect-tab"
    records, sender, identifiers = observations()
    operation = identifiers[3] if match else uuid4().hex
    records.insert(1, sender + "\t" + operation + "\t" + identifiers[2])
    report = capture_review_tabs(server, context, payload, path, cookie, csrf, records)
    assert report["incident_brief"]["action"] == "Prompt review"
    assert ("operation_link" in report["deliveries"][0]) == match
    assert report["deliveries"][0]["authority"] == "approved"
    assert call(server, path + "/stop", dict(csrf=csrf), cookie=cookie)[0] == 303
    assert call(server, path + "/feed", cookie=cookie)[0] == 403
    history = base + "/browser-reviews"
    index = call(server, history, cookie=cookie)[1]
    saved = re.search(history + r"/[a-f0-9-]{36}", index)[0]
    for suffix in ("", "/report"):
        code, output, _ = call(server, saved + suffix, cookie=cookie)
        assert code == 200 and "Prompt review" in output
        assert ("sender matches a successful network operation" in output) == match
        assert not any(value in output for value in identifiers)
    if match:
        assert "Recipient reports receipt [5]" in output
        assert "Sender reports dispatch [2]" in output
        assert "[1, 2, 3, 4, 5, 6]" in output


@pytest.mark.parametrize("purpose", ["investigation", "performance_test"])
def test_neutral_page_rediscovery_after_stop(cases, tenant, server, context, payload, purpose, monkeypatch):
    monkeypatch.delenv("GABRIEL_HERMES_QUEUE", raising=False)
    cookie, csrf, _ = connect(server)
    origin = "https://unfamiliar.invalid/"
    home = origin + "overview"
    known = origin + "docs/view-" + uuid4().hex[:10]
    other = origin + "docs/view-" + uuid4().hex[:10]
    case = cases.create_case(tenant.token, "Navigation learning", purpose=purpose)

    def visit(number, source, content, menu, target=case):
        path = f"/cases/{target['id']}/connect-tab"
        visits = []
        report = capture_review_tabs(server, context, payload, path, cookie, csrf, [content],
                                     run=number, visits=visits, source=source, menu=menu)
        assert call(server, path + "/stop", dict(csrf=csrf), cookie=cookie)[0] == 303
        assert call(server, path + "/feed", cookie=cookie)[0] == 403
        return report, visits[0]

    previous, _ = visit(0, known, "\t\tAlert ID\tSeverity\tState\n\talert-91\tHigh\tOpen", [])
    assert previous["roles"]["alert_triage"]["skill"]["executed"]
    fresh, order = visit(1, home, "Inventory", [other, known])
    enabled = purpose == "investigation"
    assert order == ([home, known, other] if enabled else [home, other, known])
    assert ("prior_case_navigation_hint" in fresh["sources"][0]["capabilities"]) == enabled
    assert not fresh["roles"]["alert_triage"]["skill"]["executed"]
    assert previous["sources"][0]["evidence"] not in json.dumps(fresh)
    distinct = cases.create_case(tenant.token, "Separate investigation")
    assert visit(2, home, "Inventory", [other, known], distinct)[1] == [home, other, known]
    assert visit(3, home, "Inventory", [other])[1] == [home, other]
    visit(4, known, "Content changed", [])
    changed, order = visit(5, home, "Inventory", [other, known])
    assert order == [home, other, known]
    assert "prior_case_navigation_hint" not in changed["sources"][0]["capabilities"]


def test_routing_lesson_requires_review_and_retrains(tenant,cases,case,server):
    from gabriel.identity.route_learning import examples,recommendation
    cookie,csrf,_=connect(server)
    def rank():
        refs=cases.retrieve_memory(tenant.token,case["id"])
        return recommendation(examples(refs,case["id"]),"alert_triage",["identity_access","threat_hunting"])
    for i in range(4):
        source=cases.create_case(tenant.token,"Generated routing example")
        path="/cases/"+str(source["id"])+"/memory"
        status,html,_=call(server,path,cookie=cookie)
        assert status==200 and "Teach Gabriel a handoff" in html
        request=re.search(r'name="request_id" value="([0-9a-f-]+)"',html.split("Teach Gabriel a handoff")[1])[1]
        fields=dict(csrf=csrf,request_id=request,lead="alert_triage",recipient="threat_hunting",confirm="yes")
        assert call(server,path+"/routing",dict(fields,request_id="invalid"),cookie=cookie)[0]==403
        assert call(server,path+"/routing",dict(fields,recipient="alert_triage"),cookie=cookie)[0]==403
        for _ in range(2):
            assert call(server,path+"/routing",fields,cookie=cookie)[0]==303
        record,= [r for r in cases.list_memory(tenant.token,source["id"])["records"] if r["case_id"]==str(source["id"])]
        assert record["status"]=="proposed" and rank() is None
        review=dict(csrf=csrf,memory_id=record["id"],decision="approved",
                    expected_digest=record["source_digest"],acknowledged="yes")
        assert call(server,path+"/review",review,cookie=cookie)[0]==303
    assert rank()=="threat_hunting"
    assert call(server,path+"/forget",dict(csrf=csrf,memory_id=record["id"]),cookie=cookie)[0]==303
    assert rank() is None


@pytest.mark.parametrize("boot",["viewer","analyst"],indirect=True)
def test_no_unauthorized_routing_note(tenant,cases,case,server):
    cookie,csrf,_=connect(server)
    path="/cases/"+str(case["id"])+"/memory"
    assert "Teach Gabriel a handoff" not in call(server,path,cookie=cookie)[1]
    fields=dict(csrf=csrf,request_id=str(uuid4()),lead="alert_triage",recipient="threat_hunting",confirm="yes")
    assert call(server,path+"/routing",fields,cookie=cookie)[0]==403
    assert not cases.get_case(tenant.token,case["id"])["evidence"]
