"""Encrypted, inert case search drafts; never send or execute queries."""
from hashlib import sha256
import re
from uuid import uuid4

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from gabriel.identity.cases import CaseService, iso
from gabriel.identity.evidence_store import canonical
from gabriel.identity.service import AccessDenied, InvalidIdentityInput, _audit, _digest, connection, identifier


def _line(value, maximum, code):
    if (type(value) is not str or not 1 <= len(value.strip()) <= maximum
            or any(ord(char) < 32 or ord(char) == 127 for char in value)):
        raise InvalidIdentityInput(code)
    try:
        value.encode('utf-8')
    except UnicodeError:
        raise InvalidIdentityInput(code) from None
    return value.strip()


def _query(value):
    if (type(value) is not str or not 1 <= len(value) <= 4096
            or any((ord(char) < 32 and char not in '\n\t') or ord(char) == 127 for char in value)):
        raise InvalidIdentityInput('invalid_search_draft_query')
    try:
        encoded=value.encode('utf-8')
    except UnicodeError:
        raise InvalidIdentityInput('invalid_search_draft_query') from None
    if not value.strip() or len(encoded)>4096:
        raise InvalidIdentityInput('invalid_search_draft_query')
    return value.strip()


def _aad(org, case_id, draft_id, creator, source_label, purpose, query_digest):
    return canonical(['search-draft-v1',str(org),str(case_id),str(draft_id),str(creator),
        source_label,purpose,query_digest])


def _syntax_review(query):
    value=query.lstrip()
    if value.startswith('Events | where '):
        fmt='kql'
    elif value.startswith('search '):
        fmt='spl'
    elif value.startswith('any where '):
        fmt='eql'
    elif any(value.startswith(key+':') for key in ('title','logsource','detection')):
        fmt='sigma_yaml'
    else:
        return dict(format='unknown',status='not_supported',validator='none',engine_tested=False)
    from gabriel.identity.catalog_detection_sources import validate_source_syntax
    result=validate_source_syntax(fmt,query)
    return dict(format=fmt,**result)


class SearchDraftService:
    def __init__(self,dsn,store):
        # Reuse case authorization without inheriting the general request executor.
        cases=CaseService(dsn,store)
        self._human=cases._human
        self._case=cases._case
        self._dsn=dsn
        self._keys=store.keys

    def _draft_member(self,conn,token,*,write=False):
        try:
            return self._human(conn,token,write=write,content=True)
        except AccessDenied as error:
            if str(error)!='operation_not_permitted':
                raise
            raise AccessDenied('search_draft_role_denied') from None

    def _query_bytes(self, row):
        sealed=bytes(row['query_ciphertext'])
        try:
            plain=AESGCM(self._keys._key(row['query_key_id'])).decrypt(
                sealed[:12],sealed[12:],
                _aad(row['organization_id'],row['case_id'],row['id'],row['created_by'],
                     row['source_label'],row['purpose'],row['query_digest']))
            if sha256(plain).hexdigest()!=row['query_digest']:
                raise ValueError
            return plain
        except Exception:
            raise AccessDenied('search_draft_integrity_failed') from None

    def _view(self, row):
        expected=sha256(canonical([str(row['organization_id']),str(row['case_id']),str(row['id']),
            str(row['created_by']),row['source_label'],row['purpose'],row['query_digest'],'draft_only'])).hexdigest()
        if expected!=row['draft_digest']:
            raise AccessDenied('search_draft_integrity_failed')
        query_text=self._query_bytes(row).decode('utf-8')
        return dict(id=str(row['id']),request_id=str(row['request_id']),case_id=str(row['case_id']),
            created_by=str(row['created_by']),source_label=row['source_label'],purpose=row['purpose'],
            query_text=query_text,syntax_review=_syntax_review(query_text),digest=row['draft_digest'],
            state='draft_only',external_submission=False,execution_state='not_available_in_this_workflow',
            created_at=iso(row['created_at']))

    def save(self, token, case_id, request_id, *, source_label, purpose, query_text):
        request_id=identifier(request_id)
        if (type(source_label) is not str or not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9 ._-]{0,79}',source_label)):
            raise InvalidIdentityInput('invalid_search_draft_source')
        source_label=source_label.strip()
        purpose=_line(purpose,300,'invalid_search_draft_purpose')
        query_text=_query(query_text)
        plain=query_text.encode('utf-8')
        query_digest=sha256(plain).hexdigest()
        with connection(self._dsn) as conn:
            p=self._draft_member(conn,token,write=True)
            case=self._case(conn,p,case_id,open_only=True)
            lock_key=str(p.organization_id)+':'+str(request_id)
            conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(lock_key,))
            prior=conn.execute('SELECT * FROM gabriel_identity.search_drafts WHERE organization_id=%s AND request_id=%s',
                (p.organization_id,request_id)).fetchone()
            if prior:
                same=(prior['case_id']==case['id'] and prior['created_by']==p.user_id
                    and prior['creator_session']==_digest(token) and prior['source_label']==source_label
                    and prior['purpose']==purpose and prior['query_digest']==query_digest)
                if not same:
                    raise AccessDenied('search_draft_request_conflict')
                return self._view(prior)
            conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',
                (str(p.organization_id)+':search-drafts:'+str(case['id']),))
            count=conn.execute('SELECT count(*) AS n FROM gabriel_identity.search_drafts WHERE organization_id=%s AND case_id=%s',
                (p.organization_id,case['id'])).fetchone()['n']
            if count>=64:
                raise AccessDenied('search_draft_limit')
            draft_id=uuid4()
            key_id=self._keys.active
            nonce=__import__('os').urandom(12)
            sealed=nonce+AESGCM(self._keys._key(key_id)).encrypt(
                nonce,plain,_aad(p.organization_id,case['id'],draft_id,p.user_id,source_label,purpose,query_digest))
            draft_digest=sha256(canonical([str(p.organization_id),str(case['id']),str(draft_id),str(p.user_id),
                source_label,purpose,query_digest,'draft_only'])).hexdigest()
            row=conn.execute('''INSERT INTO gabriel_identity.search_drafts
                (organization_id,id,request_id,case_id,created_by,creator_session,source_label,purpose,
                 query_ciphertext,query_key_id,query_digest,draft_digest)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *''',
                (p.organization_id,draft_id,request_id,case['id'],p.user_id,_digest(token),source_label,purpose,
                 sealed,key_id,query_digest,draft_digest)).fetchone()
            _audit(conn,'case.search_draft_saved',p,draft_id)
            return self._view(row)

    def list_for_case(self, token, case_id):
        with connection(self._dsn) as conn:
            p=self._draft_member(conn,token)
            case=self._case(conn,p,case_id)
            rows=conn.execute('''SELECT * FROM gabriel_identity.search_drafts
                WHERE organization_id=%s AND case_id=%s AND (%s OR created_by=%s)
                ORDER BY created_at DESC,id DESC LIMIT 65''',
                (p.organization_id,case['id'],p.role in {'owner','admin'},p.user_id)).fetchall()
            if len(rows)>64:
                raise AccessDenied('search_draft_limit')
            return [self._view(row) for row in rows]

    def read(self, token, draft_id):
        with connection(self._dsn) as conn:
            p=self._draft_member(conn,token)
            row=conn.execute('SELECT * FROM gabriel_identity.search_drafts WHERE organization_id=%s AND id=%s',
                (p.organization_id,identifier(draft_id))).fetchone()
            if not row or (p.role not in {'owner','admin'} and row['created_by']!=p.user_id):
                raise AccessDenied('search_draft_not_accessible')
            return self._view(row)
