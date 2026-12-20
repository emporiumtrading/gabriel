"""Least-privilege grants for count-only organization reports. No interactive sessions."""
import argparse
from hashlib import sha256
import json
import os
import re
import secrets
from uuid import uuid4

from gabriel.identity.cli import read_secret
from gabriel.identity.service import (AccessDenied, IdentityError, IdentityService, Principal,
                                      _audit, connection, identifier)


def issue(service, token, path, days, lifetime):
    if (type(days) is not int or days not in (1, 7, 30, 90)
            or type(lifetime) is not int or not 1 <= lifetime <= 90):
        raise ValueError('invalid grant limits')
    credential = 'gbr1_' + secrets.token_urlsafe(32)
    grant_id = uuid4()
    with connection(service._dsn) as conn:
        actor = service._admin(conn, token)
        record = conn.execute("""INSERT INTO gabriel_identity.report_grants
            (organization_id,id,issued_by,token_digest,window_days,issued_at,expires_at)
            SELECT %s,%s,%s,%s,%s,t,t + %s * interval '24 hours'
            FROM (SELECT clock_timestamp() AS t) stamp RETURNING id,window_days,expires_at""",
            (actor.organization_id, grant_id, actor.user_id, sha256(credential.encode()).hexdigest(),
             days, lifetime)).fetchone()
        _audit(conn, 'organization.report_grant_issued', actor, grant_id)
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'w') as output:
            output.write(credential + '\n')
            output.flush()
            os.fsync(output.fileno())
        return record


def revoke(service, token, grant_id):
    with connection(service._dsn) as conn:
        actor = service._admin(conn, token)
        row = conn.execute("""INSERT INTO gabriel_identity.report_revocations (organization_id,grant_id)
            SELECT organization_id,id FROM gabriel_identity.report_grants WHERE organization_id=%s AND id=%s
            ON CONFLICT DO NOTHING RETURNING grant_id""", (actor.organization_id, identifier(grant_id))).fetchone()
        if not row:
            raise AccessDenied('unknown_or_revoked_report_grant')
        _audit(conn, 'organization.report_grant_revoked', actor, row['grant_id'])
        return row


def active(service, token):
    with connection(service._dsn) as conn:
        actor = service._admin(conn, token)
        return conn.execute("""SELECT g.id, g.issued_by, g.window_days, g.expires_at
            FROM gabriel_identity.report_grants g WHERE g.organization_id=%s AND expires_at>clock_timestamp()
            AND NOT EXISTS (SELECT 1 FROM gabriel_identity.report_revocations r
                WHERE (r.organization_id,r.grant_id)=(g.organization_id,g.id))
            ORDER BY g.expires_at,g.id""", (actor.organization_id,)).fetchall()


def authorize_report(conn, credential, days):
    if not isinstance(credential, str) or not re.fullmatch(r'gbr1_[a-zA-Z0-9_-]{43}', credential):
        raise AccessDenied('invalid_report_grant')
    digest = sha256(credential.encode()).hexdigest()
    # Serialize with the administrator's revocation transaction, then read a fresh snapshot.
    org = conn.execute('SELECT organization_id FROM gabriel_identity.report_grants WHERE token_digest=%s',
                       (digest,)).fetchone()
    if not org:
        raise AccessDenied('invalid_report_grant')
    conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,73582302))', (str(org['organization_id']),))
    row = conn.execute("""SELECT g.organization_id,g.issued_by,g.id,m.role
        FROM gabriel_identity.report_grants g JOIN gabriel_identity.memberships m
          ON (m.organization_id,m.user_id)=(g.organization_id,g.issued_by)
        JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
        WHERE g.token_digest=%s AND g.window_days=%s AND g.expires_at>clock_timestamp()
          AND m.active AND u.active AND m.role IN ('admin','owner') AND NOT EXISTS
            (SELECT 1 FROM gabriel_identity.report_revocations r
             WHERE (r.organization_id,r.grant_id)=(g.organization_id,g.id))
        FOR UPDATE OF m,u""", (digest, days)).fetchone()
    if not row:
        raise AccessDenied('invalid_report_grant')
    actor = Principal(row['organization_id'], row['issued_by'], row['role'])
    _audit(conn, 'organization.report_grant_used', actor, row['id'])
    return actor


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--token-file', required=True)
    sub = parser.add_subparsers(dest='command', required=True)
    add = sub.add_parser('issue')
    add.add_argument('--output', required=True)
    add.add_argument('--days', type=int, required=True)
    add.add_argument('--lifetime-days', type=int, required=True)
    sub.add_parser('list')
    sub.add_parser('revoke').add_argument('--grant-id', required=True)
    args = parser.parse_args()
    try:
        service = IdentityService(read_secret(os.environ['GABRIEL_IDENTITY_DSN_FILE']))
        token = read_secret(args.token_file, 128)
        if args.command == 'issue':
            result = issue(service, token, args.output, args.days, args.lifetime_days)
        elif args.command == 'list':
            result = active(service, token)
        else:
            result = revoke(service, token, args.grant_id)
        print(json.dumps(result, default=str))
    except (IdentityError, ValueError, KeyError, OSError):
        parser.error('report grant operation denied')


if __name__ == '__main__':
    main()
