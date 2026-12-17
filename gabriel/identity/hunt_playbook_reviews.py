"""Distinct owner/admin approval for the exact local hunt playbook manifest."""
from hashlib import sha256
from uuid import uuid4

from gabriel.identity.evidence_store import canonical
from gabriel.identity.hunt_playbooks import manifest
from gabriel.identity.cases import iso
from gabriel.identity.service import AccessDenied,InvalidIdentityInput,_audit,connection


def _current(playbook_id,playbook_version):
    try:
        value=manifest(playbook_id)
    except ValueError:
        raise InvalidIdentityInput('unknown_hunt_playbook') from None
    if value['version']!=playbook_version:
        raise InvalidIdentityInput('hunt_playbook_version_changed')
    return value,sha256(canonical(value)).hexdigest()


def _reason(value):
    if not isinstance(value,str) or not 1<=len(value.strip())<=500 or any(ord(c)<32 or ord(c)==127 for c in value):
        raise InvalidIdentityInput('invalid_hunt_playbook_review_reason')
    return value.strip()


def review(service,token,playbook_id,playbook_version,decision,rationale):
    if not isinstance(decision,str) or decision not in {'approved','rejected','revoked'}:
        raise InvalidIdentityInput('invalid_hunt_playbook_review_decision')
    rationale=_reason(rationale)
    value,bound=_current(playbook_id,playbook_version)
    with connection(service._dsn) as conn:
        p=service._admin(conn,token)
        row=conn.execute("""INSERT INTO gabriel_identity.hunt_playbook_reviews
            (id,organization_id,playbook_id,playbook_version,registry_version,manifest_digest,state,rationale,decided_by)
            VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *""",
            (uuid4(),p.organization_id,playbook_id,playbook_version,value['registry_version'],bound,decision,rationale,p.user_id)).fetchone()
        _audit(conn,'hunt_playbook.reviewed',p,row['id'])
        return public(row)


def public(row):
    return {k:(str(row[k]) if k=='id' else row[k]) for k in ('id','playbook_id','playbook_version','registry_version','manifest_digest',
        'state','rationale','decided_by','created_at')}


def _eligible(conn,org,user):
    return conn.execute("""SELECT 1 FROM gabriel_identity.memberships m
        JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
        WHERE m.organization_id=%s AND m.user_id=%s AND u.active AND m.active
        AND m.role IN ('owner','admin')""",(org,user)).fetchone() is not None


def list_reviews(service,token):
    with connection(service._dsn) as conn:
        p=service._human(conn,token)
        rows=conn.execute("""SELECT DISTINCT ON (playbook_id)
            id,playbook_id,playbook_version,registry_version,manifest_digest,state,rationale,decided_by,created_at
            FROM gabriel_identity.hunt_playbook_reviews WHERE organization_id=%s
            ORDER BY playbook_id,created_at DESC,id DESC""",(p.organization_id,)).fetchall()
        result=[]
        for row in rows:
            try:
                current,_=_current(row['playbook_id'],row['playbook_version'])
                matches=(row['registry_version']==current['registry_version']
                    and row['manifest_digest']==sha256(canonical(current)).hexdigest())
            except InvalidIdentityInput:
                matches=False
            result.append(dict(public(row),current_manifest=matches,
                reviewer_eligible=_eligible(conn,p.organization_id,row['decided_by'])))
        return result


def require_approval(conn,principal,playbook):
    bound=sha256(canonical(playbook)).hexdigest()
    row=conn.execute("""SELECT id,playbook_version,registry_version,manifest_digest,state,decided_by,created_at
        FROM gabriel_identity.hunt_playbook_reviews
        WHERE organization_id=%s AND playbook_id=%s
        ORDER BY created_at DESC,id DESC LIMIT 1""",(principal.organization_id,playbook['id'])).fetchone()
    if (not row or row['state']!='approved' or row['playbook_version']!=playbook['version']
            or row['registry_version']!=playbook['registry_version'] or row['manifest_digest']!=bound
            or not _eligible(conn,principal.organization_id,row['decided_by'])):
        raise AccessDenied('hunt_playbook_approval_required')
    if row['decided_by']==principal.user_id:
        raise AccessDenied('hunt_playbook_distinct_reviewer_required')
    return dict(review_id=str(row['id']),reviewer_id=str(row['decided_by']),reviewed_at=iso(row['created_at']),
        manifest_digest=bound,playbook_version=row['playbook_version'])
