"""Tenant-scoped identities and revocable opaque sessions; no HTTP surface."""
from contextlib import contextmanager
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path
import re
import secrets
from uuid import UUID, uuid4

from argon2 import PasswordHasher
from argon2.exceptions import VerificationError, InvalidHashError

from gabriel.capabilities import execute

ROLES = frozenset({'owner', 'admin', 'analyst', 'viewer'})
HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
DUMMY_HASH = HASHER.hash(secrets.token_urlsafe(32))
AUDIENCE = 'gabriel-identity-v1'
MIGRATION_FILES = ((1, 'schema.sql'), (2, 'schema_v2.sql'), (3, 'schema_v3.sql'), (4, 'schema_v4.sql'), (5, 'schema_v5.sql'), (6, 'schema_v6.sql'), (7, 'schema_v7.sql'), (8, 'schema_v8.sql'), (9, 'schema_v9.sql'), (10, 'schema_v10.sql'), (11, 'schema_v11.sql'), (12, 'schema_v12.sql'), (13, 'schema_v13.sql'), (14, 'schema_v14.sql'), (15, 'schema_v15.sql'), (16, 'schema_v16.sql'), (17, 'schema_v17.sql'), (18, 'schema_v18.sql'), (19, 'schema_v19.sql'), (20, 'schema_v20.sql'), (21, 'schema_v21.sql'), (22, 'schema_v22.sql'), (23, 'schema_v23.sql'), (24, 'schema_v24.sql'), (25, 'schema_v25.sql'), (26, 'schema_v26.sql'), (27, 'schema_v27.sql'), (28, 'schema_v28.sql'), (29, 'schema_v29.sql'), (30, 'schema_v30.sql'), (31, 'schema_v31.sql'), (32, 'schema_v32.sql'), (33, 'schema_v33.sql'), (34, 'schema_v34.sql'), (35, 'schema_v35.sql'), (36, 'schema_v36.sql'), (37, 'schema_v37.sql'), (38, 'schema_v38.sql'), (39, 'schema_v39.sql'), (40, 'schema_v40.sql'), (41, 'schema_v41.sql'), (42, 'schema_v42.sql'), (43, 'schema_v43.sql'), (44, 'schema_v44.sql'), (45, 'schema_v45.sql'), (46, 'schema_v46.sql'), (47, 'schema_v47.sql'), (48, 'schema_v48.sql'), (49, 'schema_v49.sql'), (50, 'schema_v50.sql'), (51, 'schema_v51.sql'), (52, 'schema_v52.sql'), (53, 'schema_v53.sql'), (54, 'schema_v54.sql'), (55, 'schema_v55.sql'), (56, 'schema_v56.sql'), (57, 'schema_v57.sql'), (58, 'schema_v58.sql'), (59, 'schema_v59.sql'), (60, 'schema_v60.sql'), (61, 'schema_v61.sql'), (62, 'schema_v62.sql'), (63, 'schema_v63.sql'), (64, 'schema_v64.sql'), (65, 'schema_v65.sql'), (66, 'schema_v66.sql'), (67, 'schema_v67.sql'), (68, 'schema_v68.sql'), (69, 'schema_v69.sql'), (70, 'schema_v70.sql'))


class IdentityError(Exception):
    """Public errors must never contain database/credential details."""


class AuthenticationDenied(IdentityError):
    pass


class AccessDenied(IdentityError):
    pass


class InvalidIdentityInput(IdentityError):
    pass


class IdentityUnavailable(IdentityError):
    pass


class IdentityConfigurationError(IdentityError):
    pass


@dataclass(frozen=True)
class Principal:
    organization_id: UUID
    user_id: UUID
    role: str


@dataclass(frozen=True)
class SessionGrant:
    token: str = field(repr=False)
    expires_at: object


def identifier(value):
    try:
        return UUID(str(value))
    except (ValueError, TypeError, AttributeError):
        raise InvalidIdentityInput('invalid_identifier') from None


def username(value):
    if not isinstance(value, str):
        raise InvalidIdentityInput('invalid_username')
    value = value.strip().lower()
    if not re.fullmatch(r'[a-z0-9][a-z0-9._@+\-]{2,253}', value):
        raise InvalidIdentityInput('invalid_username')
    return value


def password(value, *, creating=False):
    try:
        valid = isinstance(value, str) and 0 < len(value.encode('utf-8')) <= 1024
    except UnicodeError:
        valid = False
    if not valid or (creating and len(value) < 16):
        raise InvalidIdentityInput('invalid_password_length')
    return value


def _digest(token):
    if not isinstance(token, str) or not re.fullmatch(r'gb1_[A-Za-z0-9_\-]{43}', token):
        raise AuthenticationDenied('invalid_session')
    return sha256(token.encode('ascii')).hexdigest()


def _attempt_key(org, name):
    return sha256((str(org) + '|' + name).encode('utf-8')).hexdigest()


@contextmanager
def connection(dsn, *, runtime=True):
    if not isinstance(dsn, str) or not dsn.strip():
        raise IdentityConfigurationError('database_configuration_required')
    # Offline investigation workers use the shared validation types without
    # opening storage. Require the driver whenever a connection is requested.
    import psycopg
    from psycopg.rows import dict_row

    try:
        with psycopg.connect(dsn, row_factory=dict_row, connect_timeout=5,
                             options='-c search_path=pg_catalog -c statement_timeout=5000 -c lock_timeout=3000') as conn:
            if runtime:
                role = conn.execute('''SELECT r.rolsuper, r.rolbypassrls,
                    r.rolcreatedb,r.rolcreaterole,r.rolreplication,
                    pg_has_role(current_user, n.nspowner, 'MEMBER') AS owns_schema,
                    has_table_privilege(current_user, 'gabriel_identity.audit_events', 'UPDATE,DELETE,TRUNCATE') AS edits_audit
                    FROM pg_roles r CROSS JOIN pg_namespace n
                    WHERE r.rolname = current_user AND n.nspname = 'gabriel_identity' ''').fetchone()
                if not role or any(role.values()):
                    raise IdentityConfigurationError('restricted_runtime_role_required')
            yield conn
    except psycopg.Error:
        raise IdentityUnavailable('identity_storage_unavailable') from None


def _audit(conn, event, principal=None, target=None):
    conn.execute('''INSERT INTO gabriel_identity.audit_events
        (id, organization_id, actor_id, event, target_id) VALUES (%s,%s,%s,%s,%s)''',
        (uuid4(), principal.organization_id if principal else None,
         principal.user_id if principal else None, event, target))


def migrate(owner_dsn):
    with connection(owner_dsn, runtime=False) as conn:
        conn.execute('SELECT pg_advisory_xact_lock(73582301)')
        conn.execute('CREATE SCHEMA IF NOT EXISTS gabriel_identity')
        conn.execute('REVOKE ALL ON SCHEMA gabriel_identity FROM PUBLIC')
        conn.execute('''CREATE TABLE IF NOT EXISTS gabriel_identity.migrations
            (version integer PRIMARY KEY, checksum text NOT NULL)''')
        versions = conn.execute('SELECT version,checksum FROM gabriel_identity.migrations ORDER BY version').fetchall()
        if [row['version'] for row in versions] != [v for v, _ in MIGRATION_FILES[:len(versions)]]:
            raise IdentityConfigurationError('unsupported_migration_history')
        for version, filename in MIGRATION_FILES:
            script = Path(__file__).with_name(filename).read_text()
            checksum = sha256(script.encode()).hexdigest()
            existing = next((row for row in versions if row['version'] == version), None)
            if existing:
                if existing['checksum'] != checksum:
                    raise IdentityConfigurationError('migration_checksum_mismatch')
            else:
                conn.execute(script)
                conn.execute('INSERT INTO gabriel_identity.migrations VALUES (%s,%s)', (version, checksum))


def provision_organization(owner_dsn, name, login, secret):
    if not isinstance(name, str) or not 1 <= len(name.strip()) <= 100 or any(ord(c) < 32 for c in name):
        raise InvalidIdentityInput('invalid_organization_name')
    login, secret = username(login), password(secret, creating=True)
    org_id, user_id = uuid4(), uuid4()
    hashed = HASHER.hash(secret)
    with connection(owner_dsn, runtime=False) as conn:
        conn.execute('INSERT INTO gabriel_identity.organizations VALUES (%s,%s)', (org_id, name.strip()))
        conn.execute('''INSERT INTO gabriel_identity.users
            (organization_id,id,username,password_hash) VALUES (%s,%s,%s,%s)''',
            (org_id, user_id, login, hashed))
        conn.execute('INSERT INTO gabriel_identity.memberships VALUES (%s,%s,%s,true)', (org_id, user_id, 'owner'))
        _audit(conn, 'identity.organization_provisioned', Principal(org_id, user_id, 'owner'), user_id)
    return org_id, user_id


def _revoke_reports(conn, org, user_id):
    conn.execute("""INSERT INTO gabriel_identity.report_revocations (organization_id,grant_id)
        SELECT organization_id,id FROM gabriel_identity.report_grants
        WHERE organization_id=%s AND issued_by=%s AND expires_at>clock_timestamp()
        ON CONFLICT DO NOTHING""", (org,user_id))


class IdentityService:
    def __init__(self, dsn):
        self._dsn = dsn

    def _principal(self, conn, token, *, lock=False, refresh=True):
        query = '''SELECT s.organization_id,s.user_id,m.role FROM gabriel_identity.sessions s
            JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(s.organization_id,s.user_id)
            JOIN gabriel_identity.memberships m ON (m.organization_id,m.user_id)=(s.organization_id,s.user_id)
            WHERE s.token_digest=%s AND s.audience=%s AND s.revoked_at IS NULL
              AND s.expires_at > clock_timestamp() AND u.active AND m.active'''
        parameters = (_digest(token), AUDIENCE)
        row = conn.execute(query, parameters).fetchone()
        if row and lock:
            # One order for login, revocation and target changes avoids session/user lock cycles.
            conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,73582302))', (str(row['organization_id']),))
            row = conn.execute(query + ' FOR UPDATE OF s,u,m', parameters).fetchone()
        if not row:
            raise AuthenticationDenied('invalid_session')
        if not refresh:
            return Principal(**row)
        refreshed=conn.execute('''UPDATE gabriel_identity.sessions s SET expires_at=clock_timestamp()+interval '1 hour'
            FROM gabriel_identity.users u JOIN gabriel_identity.memberships m
              ON (m.organization_id,m.user_id)=(u.organization_id,u.id)
            WHERE s.token_digest=%s AND s.organization_id=u.organization_id AND s.user_id=u.id
              AND s.audience=%s AND s.revoked_at IS NULL AND s.expires_at>clock_timestamp()
              AND s.expires_at<=clock_timestamp()+interval '55 minutes'
              AND u.active AND m.active RETURNING s.token_digest''',(_digest(token),AUDIENCE)).fetchone()
        if not refreshed:
            # Avoid rewriting the same session row on every page/API request.
            # Revalidate after the conditional touch so a concurrent logout or
            # membership revocation still denies this request.
            row=conn.execute(query,parameters).fetchone()
            if not row:raise AuthenticationDenied('invalid_session')
        return Principal(**row)

    def _admin(self, conn, token):
        principal = self._principal(conn, token, lock=True)
        if principal.role not in {'owner', 'admin'}:
            raise AccessDenied('operation_not_permitted')
        return principal

    def login(self, organization_id, login, secret):
        try:
            org, name, secret = identifier(organization_id), username(login), password(secret)
        except InvalidIdentityInput:
            raise AuthenticationDenied('invalid_credentials') from None
        key = _attempt_key(org, name)
        # Commit admission before locking an account: concurrent guesses share one budget.
        with connection(self._dsn) as conn:
            count = conn.execute('''INSERT INTO gabriel_identity.login_attempts
                (identity_digest,attempts) VALUES (%s,1)
                ON CONFLICT (identity_digest) DO UPDATE SET
                  attempts=CASE WHEN login_attempts.window_started < clock_timestamp()-interval '15 minutes'
                     THEN 1 ELSE LEAST(login_attempts.attempts+1,6) END,
                  window_started=CASE WHEN login_attempts.window_started < clock_timestamp()-interval '15 minutes'
                     THEN clock_timestamp() ELSE login_attempts.window_started END
                RETURNING attempts''', (key,)).fetchone()['attempts']
            _audit(conn, 'identity.login_admission')
        if count > 5:
            raise AuthenticationDenied('invalid_credentials')
        grant = None
        with connection(self._dsn) as conn:
            conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,73582302))', (str(org),))
            row = conn.execute('''SELECT u.id,u.password_hash,u.active AS user_active,m.active,m.role
                FROM gabriel_identity.users u JOIN gabriel_identity.memberships m
                  ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
                WHERE u.organization_id=%s AND u.username=%s FOR UPDATE OF u,m''', (org, name)).fetchone()
            try:
                verified = HASHER.verify(row['password_hash'] if row else DUMMY_HASH, secret)
            except (VerificationError, InvalidHashError):
                verified = False
            if verified and row and row['user_active'] and row['active']:
                if HASHER.check_needs_rehash(row['password_hash']):
                    conn.execute('UPDATE gabriel_identity.users SET password_hash=%s WHERE organization_id=%s AND id=%s',
                                 (HASHER.hash(secret), org, row['id']))
                token = 'gb1_' + secrets.token_urlsafe(32)
                expires = conn.execute('''INSERT INTO gabriel_identity.sessions
                    (token_digest,organization_id,user_id,audience,expires_at)
                    VALUES (%s,%s,%s,%s,clock_timestamp()+interval '1 hour') RETURNING expires_at''',
                    (_digest(token), org, row['id'], AUDIENCE)).fetchone()['expires_at']
                conn.execute('UPDATE gabriel_identity.login_attempts SET attempts=0,window_started=clock_timestamp() WHERE identity_digest=%s', (key,))
                principal = Principal(org, row['id'], row['role'])
                _audit(conn, 'identity.login_succeeded', principal)
                grant = SessionGrant(token, expires)
            else:
                _audit(conn, 'identity.login_failed')
        if grant is None:
            raise AuthenticationDenied('invalid_credentials')
        return grant

    def link_oidc_identity(self, token, user_id, issuer, subject):
        """Attach one verified (issuer, subject) to a pre-provisioned member."""
        from urllib.parse import urlsplit
        if (type(issuer) is not str or not 1<=len(issuer)<=2048
                or type(subject) is not str or not 1<=len(subject)<=512
                or any(ord(c)<32 or ord(c)==127 for c in subject)):
            raise InvalidIdentityInput('invalid_federated_identity')
        try: parts=urlsplit(issuer)
        except ValueError: raise InvalidIdentityInput('invalid_federated_identity') from None
        if (parts.scheme!='https' or not parts.hostname or parts.username or parts.password
                or parts.query or parts.fragment):
            raise InvalidIdentityInput('invalid_federated_identity')
        with connection(self._dsn) as conn:
            principal=self._admin(conn,token)
            target=self._target(conn,principal,user_id)
            conn.execute('''INSERT INTO gabriel_identity.oidc_subject_mappings
                (organization_id,issuer,subject,user_id,created_by)
                VALUES (%s,%s,%s,%s,%s)''',
                (principal.organization_id,issuer,subject,target['id'],principal.user_id))
            _audit(conn,'identity.oidc_subject_linked',principal,target['id'])
        return dict(organization_id=str(principal.organization_id),user_id=str(target['id']))

    def list_oidc_identities(self,token):
        with connection(self._dsn) as conn:
            principal=self._admin(conn,token)
            return conn.execute('''SELECT m.user_id,u.username,m.issuer,m.subject,m.created_at
                FROM gabriel_identity.oidc_subject_mappings m JOIN gabriel_identity.users u
                  ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
                WHERE m.organization_id=%s ORDER BY u.username''',(principal.organization_id,)).fetchall()

    def unlink_oidc_identity(self,token,user_id):
        with connection(self._dsn) as conn:
            principal=self._admin(conn,token);target=self._target(conn,principal,user_id)
            row=conn.execute('''DELETE FROM gabriel_identity.oidc_subject_mappings
                WHERE organization_id=%s AND user_id=%s RETURNING user_id''',
                (principal.organization_id,target['id'])).fetchone()
            if not row: raise AccessDenied('federated_identity_not_found')
            conn.execute('UPDATE gabriel_identity.sessions SET revoked_at=clock_timestamp() '
                'WHERE organization_id=%s AND user_id=%s',(principal.organization_id,target['id']))
            _revoke_reports(conn, principal.organization_id, target['id'])
            _audit(conn,'identity.oidc_subject_unlinked',principal,target['id'])

    def login_oidc(self, claims):
        """Issue a normal revocable session for an already mapped, active identity.

        Callers must pass only the minimized result of validate_oidc_id_token.
        """
        fields={'issuer','subject','client_id','issued_at','expires_at','auth_time','amr','acr'}
        if (type(claims) is not dict or set(claims)!=fields or type(claims['issuer']) is not str
                or type(claims['subject']) is not str or not claims['issuer'] or not claims['subject']):
            raise AuthenticationDenied('federated_identity_denied')
        identity_digest=sha256(('oidc|'+claims['issuer']+'|'+claims['subject']).encode()).hexdigest()
        with connection(self._dsn) as conn:
            count=conn.execute('''INSERT INTO gabriel_identity.login_attempts(identity_digest,attempts)
                VALUES (%s,1) ON CONFLICT (identity_digest) DO UPDATE SET
                attempts=CASE WHEN login_attempts.window_started<clock_timestamp()-interval '15 minutes'
                    THEN 1 ELSE LEAST(login_attempts.attempts+1,6) END,
                window_started=CASE WHEN login_attempts.window_started<clock_timestamp()-interval '15 minutes'
                    THEN clock_timestamp() ELSE login_attempts.window_started END RETURNING attempts''',
                (identity_digest,)).fetchone()['attempts']
            _audit(conn,'identity.federated_login_admission')
        if count>5: raise AuthenticationDenied('federated_identity_denied')
        grant=None
        with connection(self._dsn) as conn:
            initial=conn.execute('''SELECT organization_id,user_id FROM gabriel_identity.oidc_subject_mappings
                WHERE issuer=%s AND subject=%s''',(claims['issuer'],claims['subject'])).fetchone()
            if initial:
                conn.execute('SELECT pg_advisory_xact_lock(hashtextextended(%s,73582302))',
                    (str(initial['organization_id']),))
            # Link and unlink take the same organization lock. Recheck the exact
            # mapping under it without requiring UPDATE on the insert/delete-only table.
            row=conn.execute('''SELECT m.organization_id,m.user_id,g.role,g.active AS membership_active,
                    u.active AS user_active FROM gabriel_identity.oidc_subject_mappings m
                JOIN gabriel_identity.memberships g ON (g.organization_id,g.user_id)=(m.organization_id,m.user_id)
                JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
                WHERE m.issuer=%s AND m.subject=%s AND m.organization_id=%s AND m.user_id=%s
                FOR UPDATE OF g,u''',
                (claims['issuer'],claims['subject'],initial['organization_id'],initial['user_id'])).fetchone() if initial else None
            if not row or not row['membership_active'] or not row['user_active']:
                _audit(conn,'identity.federated_login_failed')
            else:
                token='gb1_'+secrets.token_urlsafe(32)
                expires=conn.execute('''INSERT INTO gabriel_identity.sessions
                    (token_digest,organization_id,user_id,audience,expires_at)
                    VALUES (%s,%s,%s,%s,clock_timestamp()+interval '1 hour') RETURNING expires_at''',
                    (_digest(token),row['organization_id'],row['user_id'],AUDIENCE)).fetchone()['expires_at']
                _audit(conn,'identity.federated_login_succeeded',Principal(row['organization_id'],row['user_id'],row['role']))
                conn.execute('UPDATE gabriel_identity.login_attempts SET attempts=0,window_started=clock_timestamp() '
                    'WHERE identity_digest=%s',(identity_digest,))
                grant=SessionGrant(token,expires)
        if grant is None: raise AuthenticationDenied('federated_identity_denied')
        return grant

    def whoami(self, token):
        with connection(self._dsn) as conn:
            return self._principal(conn, token)

    def execute(self, token, request):
        with connection(self._dsn) as conn:
            principal = self._principal(conn, token, lock=True)
            result = execute(request)
            return {'organization_id': str(principal.organization_id), 'user_id': str(principal.user_id),
                    'role': principal.role, 'result': result}

    def logout(self, token):
        with connection(self._dsn) as conn:
            principal = self._principal(conn, token, lock=True)
            _audit(conn, 'identity.session_revoked', principal)
            conn.execute('UPDATE gabriel_identity.sessions SET revoked_at=clock_timestamp() WHERE token_digest=%s', (_digest(token),))

    def pilot_session_overview(self, token):
        """Return live local sign-in counts, never credentials or member identifiers."""
        with connection(self._dsn) as conn:
            p = self._admin(conn, token)
            return conn.execute("""WITH valid_session_counts AS (
                SELECT user_id,count(*) AS n FROM gabriel_identity.sessions
                WHERE organization_id=%s AND audience=%s AND revoked_at IS NULL
                    AND expires_at>statement_timestamp()
                GROUP BY user_id
            )
            SELECT m.role,count(*) AS enabled_accounts,count(sc.user_id) AS accounts_with_sessions,
                COALESCE(sum(sc.n),0)::bigint AS valid_sessions
            FROM gabriel_identity.memberships m
            JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
            LEFT JOIN valid_session_counts sc ON sc.user_id=m.user_id
            WHERE m.organization_id=%s AND m.active AND u.active
            GROUP BY m.role
            """, (p.organization_id, AUDIENCE, p.organization_id)).fetchall()

    def list_members(self, token):
        with connection(self._dsn) as conn:
            principal = self._admin(conn, token)
            return conn.execute('''SELECT u.id,u.username,m.role,m.active
                FROM gabriel_identity.users u JOIN gabriel_identity.memberships m
                  ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
                WHERE u.organization_id=%s ORDER BY u.username''', (principal.organization_id,)).fetchall()

    def create_member(self, token, login, secret, role='analyst'):
        login, secret = username(login), password(secret, creating=True)
        if not isinstance(role, str) or role not in ROLES:
            raise InvalidIdentityInput('invalid_role')
        hashed, user_id = HASHER.hash(secret), uuid4()
        with connection(self._dsn) as conn:
            principal = self._admin(conn, token)
            if principal.role == 'admin' and role in {'owner', 'admin'}:
                raise AccessDenied('operation_not_permitted')
            _audit(conn, 'identity.member_created', principal, user_id)
            conn.execute('''INSERT INTO gabriel_identity.users
                (organization_id,id,username,password_hash) VALUES (%s,%s,%s,%s)''',
                (principal.organization_id, user_id, login, hashed))
            conn.execute('INSERT INTO gabriel_identity.memberships VALUES (%s,%s,%s,true)',
                         (principal.organization_id, user_id, role))
        return user_id

    def _target(self, conn, principal, user_id):
        row = conn.execute('''SELECT u.id,u.username,m.role,m.active FROM gabriel_identity.users u
            JOIN gabriel_identity.memberships m ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
            WHERE u.organization_id=%s AND u.id=%s FOR UPDATE OF u,m''',
            (principal.organization_id, identifier(user_id))).fetchone()
        if not row or (principal.role == 'admin' and row['role'] in {'owner', 'admin'}):
            raise AccessDenied('operation_not_permitted')
        return row

    def set_membership(self, token, user_id, role, active):
        if not isinstance(role, str) or role not in ROLES or type(active) is not bool:
            raise InvalidIdentityInput('invalid_membership')
        with connection(self._dsn) as conn:
            principal = self._admin(conn, token)
            target = self._target(conn, principal, user_id)
            if principal.role == 'admin' and role in {'owner', 'admin'}:
                raise AccessDenied('operation_not_permitted')
            if target['role'] == 'owner' and target['active'] and (role != 'owner' or not active):
                count = conn.execute('''SELECT count(*) AS n FROM gabriel_identity.memberships m
                    JOIN gabriel_identity.users u ON (u.organization_id,u.id)=(m.organization_id,m.user_id)
                    WHERE m.organization_id=%s AND m.role='owner' AND m.active AND u.active''',
                    (principal.organization_id,)).fetchone()['n']
                if count <= 1:
                    raise AccessDenied('last_owner_required')
            self._apply_membership(conn, principal, target['id'], role, active)

    def set_pilot_member_access(self, token, user_id, active):
        """Change access without accepting a role from the local workbench."""
        if type(active) is not bool:
            raise InvalidIdentityInput('invalid_membership')
        with connection(self._dsn) as conn:
            principal = self._admin(conn, token)
            target = self._target(conn, principal, user_id)
            if target['role'] not in {'analyst', 'viewer'} or target['id'] == principal.user_id:
                raise AccessDenied('operation_not_permitted')
            if target['active'] != active:
                self._apply_membership(conn, principal, target['id'], target['role'], active)

    @staticmethod
    def _apply_membership(conn, principal, user_id, role, active):
        _revoke_reports(conn, principal.organization_id, user_id)
        _audit(conn, 'identity.membership_changed', principal, user_id)
        conn.execute('UPDATE gabriel_identity.memberships SET role=%s,active=%s WHERE organization_id=%s AND user_id=%s',
                     (role, active, principal.organization_id, user_id))
        conn.execute('UPDATE gabriel_identity.sessions SET revoked_at=clock_timestamp() WHERE organization_id=%s AND user_id=%s',
                     (principal.organization_id, user_id))
        conn.execute('UPDATE gabriel_identity.service_grants SET revoked_at=clock_timestamp() WHERE organization_id=%s AND issued_by=%s',
                     (principal.organization_id, user_id))

    def reset_password(self, token, user_id, secret):
        hashed = HASHER.hash(password(secret, creating=True))
        with connection(self._dsn) as conn:
            principal = self._admin(conn, token)
            target = self._target(conn, principal, user_id)
            _revoke_reports(conn, principal.organization_id, target['id'])
            _audit(conn, 'identity.password_reset', principal, target['id'])
            conn.execute('UPDATE gabriel_identity.users SET password_hash=%s WHERE organization_id=%s AND id=%s',
                         (hashed, principal.organization_id, target['id']))
            conn.execute('UPDATE gabriel_identity.sessions SET revoked_at=clock_timestamp() WHERE organization_id=%s AND user_id=%s',
                         (principal.organization_id, target['id']))
            conn.execute('UPDATE gabriel_identity.service_grants SET revoked_at=clock_timestamp() WHERE organization_id=%s AND issued_by=%s',
                         (principal.organization_id, target['id']))
            conn.execute('UPDATE gabriel_identity.login_attempts SET attempts=0,window_started=clock_timestamp() WHERE identity_digest=%s',
                         (_attempt_key(principal.organization_id, target['username']),))
