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
