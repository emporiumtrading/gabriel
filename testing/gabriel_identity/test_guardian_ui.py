"""Offline presentation checks using synthetic, case-scoped status records."""
import base64
from hashlib import sha256
from xml.etree import ElementTree
from uuid import uuid4

from gabriel.identity import guardian_ui as ui
from gabriel.identity import workbench as wb
from gabriel.identity.specialist_contracts import ROLES


def test_portraits_match_all_roles():
    assert set(ui.TEAM)==set(ROLES)
    art=ElementTree.fromstring(ui.ART)
    ids=[n.get('id') for n in art.iter() if n.get('id')]
    assert len(ids)==len(set(ids))
    assert len(set(v[0] for v in ui.TEAM.values()))==13
    assert all('guard-'+name in ids for name,_,_ in ui.TEAM.values())
    assert 'guard-Gabriel' in ids
    assert '<script' not in ui.ART and 'onload=' not in ui.ART


def test_room_escapes_and_limits_records():
    run=str(uuid4())
    payload='<img src=x onerror=alert(1)>'
    record=dict(id=run,question=payload,input_evidence_id=str(uuid4()),specialist_answers=[
        dict(role='alert_triage',round=1,evidence_id=str(uuid4()))],updated_at='now',
        state='delegating',activity={'specialists':[dict(role='alert_triage',state='running')]})
    sources=dict(sources=[dict(id=str(uuid4()),browser='chrome',health='coverage_gap',page_visibility='unverified',
                              captured_observations=1,last_capture=payload)]*9)
    html=ui.room('/cases/'+str(uuid4()),[record],[wb.activity_status(record,ROLES)],sources,lambda _,label,text:text,True,True)
    assert payload not in html and '&lt;img' in html
    assert html.count('class="guardian-source"')==8
    assert html.count('data-role=')==14
    assert 'data-role="alert_triage" data-state="running"' in html
    assert 'data-answer="alert_triage"' in html
    assert 'name="approved"' not in html and 'value="draft"' in html


def test_no_simulated_evidence_or_dispatch_in_empty_closed_case():
    html=ui.room('/cases/'+str(uuid4()),[],[],dict(sources=[]),None,False,False)
    assert 'Case closed' in html and 'No run selected' in html
    assert 'textarea' not in html and 'Connect a tab' not in html
    assert 'DEMO 042' not in html and 'Splunk' not in html
    assert 'fetch(' not in ui.SCRIPT and 'innerHTML' not in ui.SCRIPT
    for body,digest in [(ui.SCRIPT,ui.SCRIPT_HASH),(wb.WORKBENCH_STYLE,wb.STYLE_HASH)]:
        assert base64.b64encode(sha256(body.encode()).digest()).decode()==digest


def test_case_tools_respect_role():
    viewer=ui.case_tools('/cases/example','viewer')
    owner=ui.case_tools('/cases/example','owner')
    for path in ('/governance','/report-history','/compare-evidence','/triage'):
        assert path not in viewer and path in owner
    assert ui.strip('/cases/example').count('<use ')==13


def test_discovery_group_bounds_and_stop():
    from types import SimpleNamespace
    from unittest.mock import Mock
    import pytest
    from gabriel.identity.workbench_browser import WorkbenchBrowser,AccessDenied
    service=Mock()
    root=WorkbenchBrowser(service,'fake','https://localhost')
    for index in range(8):
        if index:
            root,_=root.additional('case')
        root.case_id='case'
        root.origin='chrome-extension://'+'a'*32
        root.discovery=True
        root.gateway=SimpleNamespace(_claimed=True,lease_id=str(index))
        with pytest.raises(AccessDenied):
            root.additional('another')
    with pytest.raises(AccessDenied):
        root.additional('case')
    assert len(root.previous)==7
    root.stop()
    assert [call.args[1] for call in service.revoke_browser_lease.call_args_list]==list(map(str,range(8)))
    assert root.case_id is None and not root.previous


def test_supervisor_handoffs_cover_every_role_offline(monkeypatch):
    from types import SimpleNamespace
    from contextlib import nullcontext
    from gabriel.identity import hermes_supervisor as h, specialist_agents as agents
    roles=list(ROLES)
    reports=[]
    dispatched=[]
    service=SimpleNamespace(_human=lambda *a,**k:None)
    meta=dict(model='fixture',provider='fixture',specialist_model='fixture',specialist_provider='fixture',
              key_scope='personal',input_evidence_id=str(uuid4()),selected_leases=[])
    monkeypatch.setattr(h,'connection',lambda _:nullcontext())
    service._dsn=None
    monkeypatch.setattr(h,'active',lambda *a:({'case_id':str(uuid4())},meta,{}))
    monkeypatch.setattr(h,'update_activity',lambda *a,**k:None)

    def dispatch(service,vault,token,case,request,role,evidence,**kwargs):
        dispatched.append(role)
        return dict(state='completed_requires_review',model_used=False,steps=[])

    def stage(service,vault,token,run,phase,progress=()):
        if phase=='plan':
            return dict(requested_actions=batch),str(uuid4())
        assert phase=='report'
        reports.append([item['role'] for item in progress])
        return {},str(uuid4())

    monkeypatch.setattr(agents,'start',dispatch)
    monkeypatch.setattr(h,'stage',stage)
    for i in range(0,len(roles),h.MAX_SELECTED_ROLES):
        batch=roles[i:i+h.MAX_SELECTED_ROLES]
        result=h.resume(service,None,'fixture',str(uuid4()))
        assert result['report_answer_evidence_id'] and not result['quality_qualified']
        assert reports[-1]==batch
    assert len(reports)==4 and dispatched==roles


def test_packaged_voices_and_navigation():
    pack=ui.voice_pack()
    assert pack.count('data:audio/mpeg;base64,')==15
    assert all('data-voice="'+key+'"' in pack for key in (*ROLES,'supervisor','report'))
    assert 'speechSynthesis' not in ui.SCRIPT
    assert 'Case overview' in ui.trail('/cases/'+str(uuid4())+'/agents')
    assert 'Case overview' not in ui.trail('/cases/new')
    assert '/data-governance' not in ui.navigation('/cases','analyst',False)
    assert '/members' not in ui.navigation('/cases','viewer',True)
    assert 'href="/reviews" aria-current="page"' in ui.navigation('/escalations','analyst',False)
