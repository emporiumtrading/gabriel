"""Encrypted search draft storage is tenant and creator scoped and has no execution path."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import sha256
import secrets
from uuid import uuid4

import pytest

from gabriel.identity.search_drafts import SearchDraftService
from gabriel.identity.service import AccessDenied, InvalidIdentityInput
from testing.gabriel_identity.test_cases_integration import case, cases
from testing.gabriel_identity.test_identity_integration import database, tenant, owner_connection

pytestmark=pytest.mark.integration


def test_search_draft_is_encrypted_scoped_and_never_executed(tenant,cases,case):
    secret_query='source.ip:10.0.0.7 and event.kind:authentication'
    drafts=SearchDraftService(tenant.db.app,cases.store)
    password=secrets.token_urlsafe(24)
    analyst_id=tenant.service.create_member(tenant.token,'draft-analyst',password,'analyst')
    analyst=tenant.service.login(tenant.org,'draft-analyst',password)
    request_id=str(uuid4())
    saved=drafts.save(analyst.token,case['id'],request_id,source_label='Security console',
        purpose='Review generated authentication evidence',query_text=secret_query)
    assert saved['state']=='draft_only'
    assert saved['external_submission'] is False
    assert saved['execution_state']=='not_available_in_this_workflow'
    assert saved['query_text']==secret_query
    replay=drafts.save(analyst.token,case['id'],request_id,source_label='Security console',
        purpose='Review generated authentication evidence',query_text=secret_query)
    assert replay['id']==saved['id'] and replay['digest']==saved['digest']
    with owner_connection(tenant.db) as conn:
        row=conn.execute('SELECT * FROM gabriel_identity.search_drafts WHERE id=%s',(saved['id'],)).fetchone()
        assert secret_query.encode() not in bytes(row['query_ciphertext'])
        assert row['query_digest']==sha256(secret_query.encode()).hexdigest()
    other_password=secrets.token_urlsafe(24)
    tenant.service.create_member(tenant.token,'other-draft-analyst',other_password,'analyst')
    other=tenant.service.login(tenant.org,'other-draft-analyst',other_password)
    assert drafts.list_for_case(other.token,case['id'])==[]
    with pytest.raises(AccessDenied,match='search_draft_not_accessible'):
        drafts.read(other.token,saved['id'])
    owner_view=drafts.read(tenant.token,saved['id'])
    assert owner_view['query_text']==secret_query
    assert str(analyst_id)==saved['created_by']
    assert not any(hasattr(drafts,name) for name in ('execute','dispatch','send_to_console'))


def test_search_draft_inputs_are_bounded_and_idempotency_conflicts_fail(tenant,cases,case):
    drafts=SearchDraftService(tenant.db.app,cases.store)
    request_id=str(uuid4())
    args=dict(source_label='EDR console',purpose='Review a narrow generated case',query_text='event.kind:process')
    with pytest.raises(InvalidIdentityInput,match='invalid_search_draft_query'):
        drafts.save(tenant.token,case['id'],request_id,**{**args,'query_text':'x'*4097})
    with pytest.raises(InvalidIdentityInput,match='invalid_search_draft_source'):
        drafts.save(tenant.token,case['id'],request_id,**{**args,'source_label':'https://example.invalid'})
    saved=drafts.save(tenant.token,case['id'],request_id,**args)
    with pytest.raises(AccessDenied,match='search_draft_request_conflict'):
        drafts.save(tenant.token,case['id'],request_id,**{**args,'query_text':'different query'})
    assert drafts.read(tenant.token,saved['id'])['query_text']==args['query_text']


def test_viewer_cannot_create_or_read_search_drafts(tenant,cases,case):
    drafts=SearchDraftService(tenant.db.app,cases.store)
    draft=drafts.save(tenant.token,case['id'],str(uuid4()),source_label='Lab console',
        purpose='Review local fixture',query_text='status:open')
    password=secrets.token_urlsafe(24)
    tenant.service.create_member(tenant.token,'draft-viewer',password,'viewer')
    viewer=tenant.service.login(tenant.org,'draft-viewer',password)
    with pytest.raises(AccessDenied,match='search_draft_role_denied'):
        drafts.list_for_case(viewer.token,case['id'])
    with pytest.raises(AccessDenied,match='search_draft_role_denied'):
        drafts.save(viewer.token,case['id'],str(uuid4()),source_label='Lab console',
            purpose='Review local fixture',query_text='status:open')



def test_search_draft_case_quota_is_enforced_under_concurrent_saves(tenant,cases,case):
    drafts=SearchDraftService(tenant.db.app,cases.store)
    for index in range(63):
        drafts.save(tenant.token,case['id'],str(uuid4()),source_label='Generated lab',
            purpose=f'Bounded draft {index}',query_text=f'event.kind:generated_{index}')

    requests=[str(uuid4()),str(uuid4())]
    def attempt(index):
        try:
            drafts.save(tenant.token,case['id'],requests[index],source_label='Generated lab',
                purpose=f'Concurrent draft {index}',query_text=f'event.kind:concurrent_{index}')
            return 'saved'
        except AccessDenied as exc:
            assert str(exc)=='search_draft_limit'
            return 'full'

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes=list(pool.map(attempt,range(2)))
    assert sorted(outcomes)==['full','saved']
    assert len(drafts.list_for_case(tenant.token,case['id']))==64
