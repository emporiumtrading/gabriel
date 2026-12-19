"""Case-bound detection changes for review and planning only; never deploy rules."""
from datetime import timedelta
from hashlib import sha256
import re
from uuid import uuid4

from psycopg.types.json import Jsonb

from gabriel.identity.cases import CaseService, iso, object_aad
from gabriel.identity.catalog_detection_sources import validate_source_syntax
from gabriel.identity.evidence_store import canonical
from gabriel.identity.service import AccessDenied, InvalidIdentityInput, _audit, _digest, connection, identifier


FORMATS = {'sigma_yaml', 'kql', 'spl', 'eql', 'query_text'}
FIELDS = {'schema_version','scope','case_id','rule_name','format','rule_text','hypothesis',
          'expected_behavior','benign_alternative','test_plan','evidence','rule_validation',
          'deployment_state','external_actions_authorized'}


def digest(value):
    return sha256(canonical(value)).hexdigest()


def _text(value, maximum, code):
    if type(value) is not str or not 1 <= len(value.strip()) <= maximum:
        raise InvalidIdentityInput(code)
    if any((ord(char)<32 and char not in '\n\r\t') or ord(char)==127 for char in value):
        raise InvalidIdentityInput(code)
    try:
        value.encode('utf-8')
    except UnicodeError:
        raise InvalidIdentityInput(code) from None
    return value.strip()


class DetectionProposalService(CaseService):
    def _row(self,conn,p,proposal_id,*,lock=False):
        row=conn.execute('SELECT * FROM gabriel_identity.detection_proposals WHERE organization_id=%s AND id=%s'
            +(' FOR UPDATE' if lock else ''),(p.organization_id,identifier(proposal_id))).fetchone()
        if not row or digest(row['payload'])!=row['digest']:
            raise AccessDenied('detection_proposal_not_accessible')
        if type(row['payload']) is not dict or set(row['payload'])!=FIELDS:
            raise AccessDenied('detection_proposal_payload_invalid')
        return row

    def _sources_current(self,conn,p,case,payload):
        for expected in payload['evidence']:
            row=self._evidence(conn,p,identifier(expected['id']))
            if (row['case_id']!=case['id'] or row['state']!='ready' or self._disposition(conn,row)
                    or row['digest']!=expected['digest']
                    or sha256(object_aad(row)).hexdigest()!=expected['context_digest']):
                return False
            self._verify(conn,row)
            chain=self._chain(conn,row)
            if not chain or chain[-1]['event_hash']!=expected['custody_head']:
                return False
        return True

    def _view(self,conn,p,row):
        case=self._case(conn,p,row['case_id'])
        decision=conn.execute('SELECT reviewer_id,decision,rationale,created_at FROM '
            'gabriel_identity.detection_proposal_decisions WHERE organization_id=%s AND proposal_id=%s',
            (p.organization_id,row['id'])).fetchone()
        current=self._sources_current(conn,p,case,row['payload'])
        expired=conn.execute('SELECT clock_timestamp() >= %s AS value',(row['expires_at'],)).fetchone()['value']
        state='expired' if expired and row['state']=='draft_submitted' else row['state']
        return dict(id=str(row['id']),case_id=str(row['case_id']),request_id=str(row['request_id']),
            requested_by=str(row['requested_by']),payload=row['payload'],digest=row['digest'],state=state,
            evidence_current=current,created_at=iso(row['created_at']),expires_at=iso(row['expires_at']),
            decision=dict(reviewer_id=str(decision['reviewer_id']),decision=decision['decision'],
                rationale=decision['rationale'],created_at=iso(decision['created_at'])) if decision else None,
            rule_validation='not_executed',syntax_review=validate_source_syntax(row['payload']['format'],
                row['payload']['rule_text']),deployment_state='not_available',external_actions_authorized=False)

    def propose(self,token,case_id,request_id,*,rule_name,rule_format,rule_text,hypothesis,
                expected_behavior,benign_alternative,test_plan,evidence_ids,ttl=1800):
        request_id=identifier(request_id)
        rule_name=_text(rule_name,80,'invalid_detection_rule_name')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9._-]{0,79}',rule_name):
            raise InvalidIdentityInput('invalid_detection_rule_name')
        if type(rule_format) is not str or rule_format not in FORMATS:
            raise InvalidIdentityInput('invalid_detection_rule_format')
        rule_text=_text(rule_text,16384,'invalid_detection_rule_text')
        hypothesis=_text(hypothesis,600,'invalid_detection_hypothesis')
        expected_behavior=_text(expected_behavior,600,'invalid_detection_expected_behavior')
        benign_alternative=_text(benign_alternative,600,'invalid_detection_benign_alternative')
        test_plan=_text(test_plan,600,'invalid_detection_test_plan')
        if type(evidence_ids) is not list or not 1<=len(evidence_ids)<=8 or type(ttl) is not int or not 60<=ttl<=3600:
            raise InvalidIdentityInput('invalid_detection_proposal')
        evidence_ids=[identifier(value) for value in evidence_ids]
        if len(set(evidence_ids))!=len(evidence_ids):
            raise InvalidIdentityInput('invalid_detection_evidence')
        with connection(self._dsn) as conn:
            p=self._human(conn,token,write=True,content=True)
            if p.role not in {'owner','admin','analyst'}:
                raise AccessDenied('detection_proposal_role_denied')
            case=self._case(conn,p,case_id,open_only=True)
            lock_key=str(p.organization_id)+':'+str(request_id)
            conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,0))',(lock_key,))
            old=conn.execute('SELECT * FROM gabriel_identity.detection_proposals WHERE organization_id=%s AND request_id=%s FOR UPDATE',
                (p.organization_id,request_id)).fetchone()
            if old:
                existing=self._row(conn,p,old['id']);payload=existing['payload']
                matches=(old['case_id']==case['id'] and old['requested_by']==p.user_id
                    and old['requester_session']==_digest(token) and payload['case_id']==str(case['id'])
                    and payload['rule_name']==rule_name and payload['format']==rule_format and payload['rule_text']==rule_text
                    and payload['hypothesis']==hypothesis and payload['expected_behavior']==expected_behavior
                    and payload['benign_alternative']==benign_alternative and payload['test_plan']==test_plan
                    and [identifier(item['id']) for item in payload['evidence']]==evidence_ids)
                if not matches:raise AccessDenied('detection_proposal_request_conflict')
                return self._view(conn,p,existing)
            evidence=[]
            for evidence_id in evidence_ids:
                row=self._evidence(conn,p,evidence_id)
                if row['case_id']!=case['id'] or row['state']!='ready' or self._disposition(conn,row):
                    raise AccessDenied('detection_proposal_evidence_unavailable')
                self._verify(conn,row);self._custody(conn,p,row,'accessed')
                chain=self._chain(conn,row);_audit(conn,'evidence.accessed',p,row['id'])
                evidence.append(dict(id=str(row['id']),digest=row['digest'],
                    context_digest=sha256(object_aad(row)).hexdigest(),custody_head=chain[-1]['event_hash']))
            payload=dict(schema_version=1,scope='gabriel-local-detection-planning-only',case_id=str(case['id']),
                rule_name=rule_name,format=rule_format,rule_text=rule_text,hypothesis=hypothesis,
                expected_behavior=expected_behavior,benign_alternative=benign_alternative,test_plan=test_plan,
                evidence=evidence,rule_validation='not_executed',deployment_state='not_available',
                external_actions_authorized=False)
            proposal_digest=digest(payload)
            count=conn.execute('SELECT count(*) AS n FROM gabriel_identity.detection_proposals WHERE organization_id=%s AND case_id=%s',
                (p.organization_id,case['id'])).fetchone()['n']
            if count>=64:raise AccessDenied('detection_proposal_limit')
            now=conn.execute('SELECT clock_timestamp() AS t').fetchone()['t']
            row=conn.execute('''INSERT INTO gabriel_identity.detection_proposals
                (organization_id,id,request_id,case_id,requested_by,requester_session,payload,digest,state,created_at,expires_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s::jsonb,%s,'draft_submitted',%s,%s) RETURNING *''',
                (p.organization_id,uuid4(),request_id,case['id'],p.user_id,_digest(token),canonical(payload).decode(),
                 proposal_digest,now,now+timedelta(seconds=ttl))).fetchone()
            _audit(conn,'detection_proposal.submitted',p,row['id'])
            return self._view(conn,p,row)

    def list_for_case(self,token,case_id):
        with connection(self._dsn) as conn:
            p=self._human(conn,token);case=self._case(conn,p,case_id)
            rows=conn.execute('SELECT * FROM gabriel_identity.detection_proposals WHERE organization_id=%s AND case_id=%s '
                'ORDER BY created_at DESC,id DESC LIMIT 65',(p.organization_id,case['id'])).fetchall()
            if len(rows)>64:raise AccessDenied('detection_proposal_limit')
            if p.role not in {'owner','admin'}:rows=[row for row in rows if row['requested_by']==p.user_id]
            return [self._view(conn,p,self._row(conn,p,row['id'])) for row in rows]

    def read(self,token,proposal_id):
        with connection(self._dsn) as conn:
            p=self._human(conn,token);row=self._row(conn,p,proposal_id)
            if p.role not in {'owner','admin'} and row['requested_by']!=p.user_id:
                raise AccessDenied('detection_proposal_not_accessible')
            return self._view(conn,p,row)

    def decide(self,token,proposal_id,expected_digest,decision,rationale):
        if decision not in {'accept_for_planning','decline'} or not re.fullmatch('[a-f0-9]{64}',str(expected_digest)):
            raise InvalidIdentityInput('invalid_detection_proposal_decision')
        rationale=_text(rationale,400,'invalid_detection_decision_rationale')
        with connection(self._dsn) as conn:
            p=self._admin(conn,token);row=self._row(conn,p,proposal_id,lock=True)
            if row['digest']!=expected_digest or row['state']!='draft_submitted':
                raise AccessDenied('detection_proposal_changed')
            if row['requested_by']==p.user_id:
                raise AccessDenied('detection_proposal_self_review_denied')
            case=self._case(conn,p,row['case_id'],open_only=True)
            now=conn.execute('SELECT clock_timestamp() AS t').fetchone()['t']
            if row['expires_at']<=now:raise AccessDenied('detection_proposal_expired')
            if not self._sources_current(conn,p,case,row['payload']):
                raise AccessDenied('detection_proposal_evidence_changed')
            state='accepted_for_planning' if decision=='accept_for_planning' else 'declined'
            conn.execute('''INSERT INTO gabriel_identity.detection_proposal_decisions
                (organization_id,id,proposal_id,reviewer_id,reviewer_session,proposal_digest,decision,rationale)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s)''',
                (p.organization_id,uuid4(),row['id'],p.user_id,_digest(token),row['digest'],decision,rationale))
            conn.execute('UPDATE gabriel_identity.detection_proposals SET state=%s WHERE organization_id=%s AND id=%s',
                (state,p.organization_id,row['id']))
            _audit(conn,'detection_proposal.'+decision,p,row['id'])
            return dict(proposal_id=str(row['id']),state=state,rule_validation='not_executed',
                deployment_state='not_available',external_actions_authorized=False)
