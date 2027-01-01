"""Finite operator installation commands; never refreshes authority automatically."""
import argparse
from datetime import datetime,timedelta,timezone
import http.client
import ipaddress
import json
import os
from pathlib import Path
import ssl
import sys
import re
from tempfile import TemporaryDirectory
import select
import socket
import socketserver
from threading import BoundedSemaphore
import time
from uuid import UUID,uuid4

from gabriel.identity.backup_archive import MAX_EVIDENCE_OBJECTS, evidence_inventory
from gabriel.identity.checkpoints import read_document,write_document
from gabriel.identity.cli import read_secret
from gabriel.identity.cases import CaseService
from gabriel.identity.evidence_store import EvidenceKeys,LocalEvidenceStore
from gabriel.identity.service import AuthenticationDenied,IdentityError,connection,migrate,provision_organization,username
from gabriel.identity.workbench import prepare_workbench,serve_workbench

ROOT=Path('/var/lib/gabriel-workbench')
PHASE='command'


def service():
    return CaseService(read_secret(os.environ['GABRIEL_IDENTITY_DSN_FILE']),
        LocalEvidenceStore(os.environ['GABRIEL_EVIDENCE_ROOT'],EvidenceKeys.from_file(os.environ['GABRIEL_EVIDENCE_KEYRING_FILE'])))


def publish(path,value):
    temporary=path.parent/('pending-'+uuid4().hex+'.json')
    write_document(temporary,value)
    os.replace(temporary,path)
    fd=os.open(path.parent,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def active():
    receipt=read_document(ROOT/'active.json',private=True)
    if set(receipt)!={'session'} or str(UUID(receipt['session']))!=receipt['session']: raise ValueError('invalid_session')
    return ROOT/receipt['session']


def tls(directory, *, database=False):
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes,serialization
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import ExtendedKeyUsageOID,NameOID
    directory=Path(directory)
    if not directory.is_dir() or any(directory.iterdir()): raise ValueError('new_tls_directory_required')
    now=datetime.now(timezone.utc)
    ca_key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    key=rsa.generate_private_key(public_exponent=65537,key_size=3072)
    ca_name='Gabriel private installation database CA' if database else 'Gabriel private test installation CA'
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,ca_name)])
    hostname='identity-db' if database else 'localhost'
    names=[x509.DNSName(hostname)]
    if not database:names.append(x509.IPAddress(ipaddress.ip_address('127.0.0.1')))
    days=90 if database else 30
    ca=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(ca_key.public_key())
        .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=days+1))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(ca_key.public_key()),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
        .add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True)
        .add_extension(x509.KeyUsage(False,False,False,False,False,True,True,False,False),critical=True).sign(ca_key,hashes.SHA256()))
    cert=(x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,hostname)]))
        .issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
        .not_valid_before(now-timedelta(minutes=5)).not_valid_after(now+timedelta(days=days))
        .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()),critical=False)
        .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()),critical=False)
        .add_extension(x509.KeyUsage(True,False,True,False,False,False,False,False,False),critical=True)
        .add_extension(x509.BasicConstraints(ca=False,path_length=None),critical=True)
        .add_extension(x509.SubjectAlternativeName(names),critical=False)
        .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]),critical=False).sign(ca_key,hashes.SHA256()))
    values={'ca.pem':ca.public_bytes(serialization.Encoding.PEM),'server.pem':cert.public_bytes(serialization.Encoding.PEM),
        'server.key':key.private_bytes(serialization.Encoding.PEM,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())}
    if database:
        values['pg_hba.conf']=b'local all all trust\nhostssl all all all scram-sha-256\nhostnossl all all all reject\n'
    for name,value in values.items():
        fd=os.open(directory/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o444)
        with os.fdopen(fd,'wb') as stream:
            stream.write(value)
            stream.flush()
            os.fsync(stream.fileno())
    # The signing key is intentionally not retained: this CA can only attest this installation.
    return {'certificate_days':days}


def initialize(payload):
    global PHASE
    if set(payload)!={'organization','username','password'}: raise ValueError('invalid_enrollment')
    owner=read_secret(os.environ['GABRIEL_MIGRATION_DSN_FILE'])
    PHASE='migration'
    migrate(owner)
    PHASE='empty_organization_check'
    with connection(owner,runtime=False) as conn:
        if conn.execute('SELECT count(*) AS n FROM gabriel_identity.organizations').fetchone()['n']:
            raise ValueError('already_initialized')
    PHASE='owner_creation'
    org,user=provision_organization(owner,payload['organization'],payload['username'],payload['password'])
    receipt={'organization_id':str(org),'user_id':str(user),'username':username(payload['username'])}
    PHASE='receipt_publication'
    write_document(ROOT/'installation.json',receipt)
    return receipt


def open_workbench(payload):
    from gabriel.identity.routing_model import require_production
    require_production()
    if set(payload) not in ({'password','port'},{'password','port','username'}) or type(payload['port']) is not int or not 1024<=payload['port']<=65535:
        raise ValueError('invalid_open_request')
    receipt=read_document(ROOT/'installation.json',private=True)
    if sum(1 for p in ROOT.iterdir() if p.is_dir())>=128: raise ValueError('session_directory_limit')
    app=service()
    grant=app.login(receipt['organization_id'],payload.get('username',receipt['username']),payload['password'])
    directory=ROOT/str(uuid4())
    try:
        if (ROOT/'active.json').exists():
            previous=active()
            try: app.logout(read_document(previous/'human.json',private=True)['token'])
            except AuthenticationDenied: pass
        prepare_workbench(app,grant.token,'https://localhost:'+str(payload['port']),directory)
        publish(ROOT/'active.json',{'session':directory.name})
    except Exception:
        app.logout(grant.token)
        raise
    return {'ticket':read_document(directory/'claim.json',private=True)['ticket'],'session_lifetime':'workbench_process'}


def _validated_oidc_settings(settings,port):
    if type(port) is not int or not 1024<=port<=65535:
        raise ValueError('invalid_oidc_callback_port')
    callback='https://localhost:'+str(port)+'/oidc/callback'
    if type(settings) is not dict or settings.get('redirect_uri')!=callback:
        raise ValueError('oidc_callback_uri_mismatch')
    from gabriel.identity.oidc_flow import OIDCFlow
    OIDCFlow(settings)
    return settings


def configure_oidc(payload):
    if type(payload) is not dict or set(payload)!={'port','settings'}:
        raise ValueError('invalid_oidc_configuration')
    settings=_validated_oidc_settings(payload['settings'],payload['port'])
    publish(ROOT/'oidc-settings.json',settings)
    return {'configured':True,'callback':settings['redirect_uri'],'network_requests':0}


def check_oidc(payload):
    if type(payload) is not dict or set(payload)!={'port'}:
        raise ValueError('invalid_oidc_configuration_check')
    settings=read_document(ROOT/'oidc-settings.json',private=True)
    _validated_oidc_settings(settings,payload['port'])
    return {'configured':True,'callback':settings['redirect_uri'],'network_requests':0}


def health():
    from gabriel.identity.routing_model import require_production
    require_production()
    directory=active()
    config=read_document(directory/'workbench.json',private=True)
    from urllib.parse import urlsplit
    client=http.client.HTTPSConnection('127.0.0.1',8444,context=ssl.create_default_context(cafile='/run/secrets/tls_ca'),timeout=3)
    try:
        client.request('GET','/cases',headers={'Host':urlsplit(config['endpoint']).netloc})
        response=client.getresponse()
        if response.status!=403: raise ValueError('unauthenticated_access_not_denied')
        response.read()
    finally: client.close()
    service().whoami(read_document(directory/'human.json',private=True)['token'])
    return {'https':True,'database_identity':True,'application_acceptance':False}


def restore_objects(stream):
    root=Path(os.environ['GABRIEL_EVIDENCE_ROOT'])
    if any(root.iterdir()): raise ValueError('empty_evidence_target_required')
    with TemporaryDirectory(prefix='.restore-',dir=root) as directory:
        staging=Path(directory)
        def stage(name,body):
            fd=os.open(staging/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'wb') as output:
                output.write(body)
                output.flush()
                os.fsync(output.fileno())
        objects,_=evidence_inventory(stream,stage=stage)
        if any(path!=staging for path in root.iterdir()):
            raise ValueError('empty_evidence_target_required')
        published=[]
        try:
            for object_id in objects:
                name=object_id+'.gbe'
                os.link(staging/name,root/name,follow_symlinks=False)
                published.append(name)
            fd=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
            try: os.fsync(fd)
            finally: os.close(fd)
        except BaseException:
            for name in published:
                if (staging/name).samefile(root/name):
                    (root/name).unlink()
            raise
    return {'restored_objects':len(objects)}


def backup_coverage(payload):
    """Compare archived object IDs to the current installation without exposing case data."""
    receipt=read_document(ROOT/'installation.json',private=True)
    if (type(payload) is not dict or set(payload)!={'identity','objects','snapshot_at'}
            or payload['identity']!=receipt or type(payload['objects']) is not list
            or len(payload['objects'])>MAX_EVIDENCE_OBJECTS or any(type(i) is not str or not re.fullmatch('[a-f0-9]{32}',i)
                                                   for i in payload['objects'])
            or len(set(payload['objects']))!=len(payload['objects'])):
        raise ValueError('invalid_backup_inventory')
    instant=datetime.fromisoformat(payload['snapshot_at'])
    if instant.utcoffset() is None or instant>datetime.now(timezone.utc):
        raise ValueError('invalid_snapshot')
    org=UUID(receipt['organization_id'])
    with connection(service()._dsn) as conn:
        reference=uuid4()
        conn.execute("""INSERT INTO gabriel_identity.audit_events(id,organization_id,event)
                        VALUES (%s,%s,'recovery.backup_assessed')""",(reference,org))
        counts=conn.execute("""
            WITH scope AS (SELECT %s::uuid AS org,%s::timestamptz AS snapshot),
            policy AS (SELECT max(days) AS floor_days,
                      (array_agg(backup_days ORDER BY revision DESC))[1] AS backup_days
                      FROM gabriel_identity.retention_policies,scope WHERE organization_id=scope.org),
            matched AS (
                SELECT e.id,e.observed_at,e.state,p.state AS disposition,
                    EXISTS (SELECT 1 FROM gabriel_identity.legal_holds h
                        WHERE h.organization_id=e.organization_id AND h.case_id=e.case_id
                        AND h.state='active') AS held
                FROM unnest(%s::uuid[]) AS input(object_id) CROSS JOIN scope s
                LEFT JOIN gabriel_identity.evidence_objects e
                    ON e.organization_id=s.org AND e.object_id=input.object_id
                LEFT JOIN gabriel_identity.purge_attempts p
                    ON p.organization_id=s.org AND p.evidence_id=e.id AND p.state IN ('prepared','completed')
            )
            SELECT floor_days,backup_days,
                s.snapshot+backup_days*interval '24 hours'<=statement_timestamp() AS backup_review_due,
                (SELECT count(*) FROM matched WHERE id IS NULL OR state<>'ready') AS unknown_or_unready,
                (SELECT count(*) FROM matched WHERE held) AS held_objects,
                (SELECT count(*) FROM matched WHERE disposition='prepared') AS pending_disposition,
                (SELECT count(*) FROM matched WHERE disposition='completed') AS removed_from_primary,
                (SELECT count(*) FROM matched WHERE observed_at+floor_days*interval '24 hours'>statement_timestamp())
                    AS inside_retention_floor,
                (SELECT count(*) FROM gabriel_identity.memory_invalidations
                    WHERE organization_id=s.org AND created_at>s.snapshot) AS later_memory_invalidations,
                (SELECT count(*) FROM gabriel_identity.memory_resets
                    WHERE organization_id=s.org AND created_at>s.snapshot) AS later_memory_resets,
                (SELECT count(*) FROM gabriel_identity.legal_holds
                    WHERE organization_id=s.org AND state='active') AS current_active_holds
            FROM scope s CROSS JOIN policy
        """,(org,instant,[UUID(x) for x in payload['objects']])).fetchone()
        return dict(audit_id=str(reference),archived_objects=len(payload['objects']),**counts,
                    review_required=True,disposal_authorized=False,external_deletion_verified=False)


def retire_restored_authority(conn):
    # Snapshot data may predate a revocation or a request to forget a reference.
    # Record the recovery boundary as a system event, never as an owner's decision.
    conn.execute("""INSERT INTO gabriel_identity.audit_events (id,organization_id,event,created_at)
        SELECT gen_random_uuid(),o.id,'recovery.authority_reset',
            greatest(clock_timestamp(),
                (SELECT max(created_at) FROM gabriel_identity.memory_records WHERE organization_id=o.id),
                (SELECT max(created_at) FROM gabriel_identity.coordinator_runs WHERE organization_id=o.id),
                (SELECT max(created_at) FROM gabriel_identity.specialist_agent_jobs WHERE organization_id=o.id),
                (SELECT max(created_at) FROM gabriel_identity.model_investigations WHERE organization_id=o.id))
        FROM gabriel_identity.organizations o""")
    conn.execute("""INSERT INTO gabriel_identity.report_revocations (organization_id,grant_id)
        SELECT organization_id,id FROM gabriel_identity.report_grants ON CONFLICT DO NOTHING""")
    conn.execute("UPDATE gabriel_identity.sessions SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL")
    conn.execute("UPDATE gabriel_identity.service_grants SET revoked_at=clock_timestamp() WHERE revoked_at IS NULL")
    conn.execute("UPDATE gabriel_identity.browser_leases SET state='disconnected' WHERE state IN ('active','pending')")
    conn.execute("UPDATE gabriel_identity.investigation_tasks SET state='cancelled' WHERE state='active'")


def relay():
    """Opaque bounded TLS forwarding to one fixed service; no credentials or target selection."""
    slots=BoundedSemaphore(4)
    class Handler(socketserver.BaseRequestHandler):
        def handle(self):
            try:
                with socket.create_connection(('workbench',8444),timeout=3) as upstream:
                    self.request.settimeout(3)
                    pair={self.request:upstream,upstream:self.request}
                    remaining=4*1024*1024
                    end=time.monotonic()+240
                    while remaining>0 and time.monotonic()<end:
                        ready,_,_=select.select(list(pair),[],[],max(0,end-time.monotonic()))
                        if not ready: return
                        for source in ready:
                            body=source.recv(min(65536,remaining))
                            if not body: return
                            remaining-=len(body)
                            pair[source].sendall(body)
            except OSError: return
    class Server(socketserver.ThreadingMixIn,socketserver.TCPServer):
        allow_reuse_address=True
        daemon_threads=True
        request_queue_size=4
        def process_request(self,request,address):
            if not slots.acquire(blocking=False): self.close_request(request);return
            try: super().process_request(request,address)
            except Exception: slots.release();raise
        def process_request_thread(self,request,address):
            try: super().process_request_thread(request,address)
            finally: slots.release()
    with Server(('0.0.0.0',8444),Handler) as server: server.serve_forever()


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=('tls','database-tls','initialize','open','oidc-config','oidc-check','serve','health','receipt','restore-receipt','revoke','restore-objects','backup-coverage','relay'))
    parser.add_argument('--directory')
    args=parser.parse_args()
    try:
        if args.command in {'tls','database-tls'}: result=tls(args.directory,database=args.command=='database-tls')
        elif args.command=='relay': relay();return 0
        elif args.command=='serve':
            serve_workbench(str(active()/'workbench.json'),'/run/secrets/tls_certificate','/run/secrets/tls_key','0.0.0.0:8444')
            return 0
        elif args.command=='health': result=health()
        elif args.command=='restore-objects': result=restore_objects(sys.stdin.buffer)
        elif args.command=='receipt': result=read_document(ROOT/'installation.json',private=True)
        elif args.command=='revoke':
            if (ROOT/'active.json').exists():
                try: service().logout(read_document(active()/'human.json',private=True)['token'])
                except AuthenticationDenied: pass
            result={'revoked':True}
        else:
            limit=MAX_EVIDENCE_OBJECTS*36+8192 if args.command=='backup-coverage' else 8192
            raw=sys.stdin.buffer.read(limit+1)
            if len(raw)>limit: raise ValueError('input_limit')
            from gabriel.identity.cli import _unique
            payload=json.loads(raw,object_pairs_hook=_unique)
            if args.command=='initialize': result=initialize(payload)
            elif args.command=='open': result=open_workbench(payload)
            elif args.command=='oidc-config': result=configure_oidc(payload)
            elif args.command=='oidc-check': result=check_oidc(payload)
            elif args.command=='backup-coverage': result=backup_coverage(payload)
            else:
                if set(payload)!={'organization_id','user_id','username'}: raise ValueError('invalid_receipt')
                migrate(read_secret(os.environ['GABRIEL_MIGRATION_DSN_FILE']))
                with connection(read_secret(os.environ['GABRIEL_MIGRATION_DSN_FILE']),runtime=False) as conn:
                    row=conn.execute('SELECT username FROM gabriel_identity.users WHERE organization_id=%s AND id=%s',
                        (str(UUID(payload['organization_id'])),str(UUID(payload['user_id'])))).fetchone()
                    if not row or row['username']!=payload['username']: raise ValueError('restore_identity_mismatch')
                    retire_restored_authority(conn)
                write_document(ROOT/'installation.json',payload)
                result={'restored_identity':True}
        print(json.dumps({'status':'ok','result':result}))
        return 0
    except (IdentityError,OSError,ValueError,TypeError,KeyError) as exc:
        print(json.dumps({'status':'denied','code':'installation_operation_denied','phase':PHASE,'kind':type(exc).__name__}))
        return 1


if __name__=='__main__': raise SystemExit(main())
