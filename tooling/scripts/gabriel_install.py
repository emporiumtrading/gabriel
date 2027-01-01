#!/usr/bin/env python3
"""Local Docker test installation controller. Requires Python 3 and Docker Compose v2."""
import argparse
import base64
from datetime import datetime, timezone
import fcntl
import getpass
import hmac
from contextlib import contextmanager
from hashlib import sha256
import json
import math
import os
from pathlib import Path
import re
import stat
import shutil
import subprocess
import sys
from time import monotonic
from tempfile import TemporaryFile
import webbrowser
from uuid import uuid4

from gabriel_identity_prepare import prepare as database_secrets
from gabriel_provider_keys import prepare as keyring
from gabriel_toolbus_prepare import prepare as toolbus_secrets

REPO=Path(__file__).resolve().parents[2]
COMPOSE=REPO/'compose.gabriel-installation.yml'
sys.path.insert(0,str(REPO))
from gabriel.identity.backup_archive import MAX_BACKUP_BYTES, evidence_inventory
NETWORK_CHECK="""import json,socket
result={'version':'gabriel-install-network-v1','dns_resolves':False,'tcp_reachable':False}
try:
    addresses=socket.getaddrinfo('identity-db',5432,socket.AF_INET,socket.SOCK_STREAM)
    result['dns_resolves']=bool(addresses)
    if addresses:
        with socket.socket(socket.AF_INET,socket.SOCK_STREAM) as client:
            client.settimeout(3)
            client.connect(addresses[0][4])
        result['tcp_reachable']=True
except OSError:
    pass
print(json.dumps(result))
"""


class InstallationNetworkError(ValueError):
    def __init__(self,phase):
        self.phase=phase
        super().__init__('installation_network_check_failed: '+phase)


DB_TLS_COMPOSE=REPO/'compose.gabriel-installation-db-tls.yml'
DB_TLS_RECEIPT='database-tls.json'
TOOLBUS_TLS_RECEIPT='toolbus-tls.json'
WEB_TLS_RECEIPT='web-tls.json'


class InstallationDatabaseTlsRequired(ValueError):
    pass


class InstallationToolbusTlsRenewalRequired(ValueError):
    pass


class InstallationUnverifiedSourceRequired(ValueError):
    pass


PROVENANCE_KEYS=('source_commit','source_tree_sha1','operator_supplied_image','image_config_sha256','provenance_override')
PROVENANCE_OVERRIDES={'uncommitted_source_accepted','unknown_source_accepted'}


class DockerOperationError(ValueError):
    def __init__(self,completed):
        super().__init__('docker_operation_failed; inspect the local Docker service and installation state')
        self.stdout=completed.stdout
        self.stderr=completed.stderr


def run(command,*,env=None,payload=None,output=None,timeout=None):
    source={'stdin':payload} if hasattr(payload,'fileno') else {'input':payload}
    completed=subprocess.run(command,cwd=REPO,env=env,**source,stdout=output if output is not None else subprocess.PIPE,
        stderr=subprocess.PIPE,check=False,timeout=timeout)
    if completed.returncode:
        try:
            diagnostic=json.loads(completed.stdout or b'{}')
            if diagnostic.get('code')=='installation_operation_denied':
                phase=diagnostic.get('phase','unknown');kind=diagnostic.get('kind','unknown')
                if re.fullmatch(r'[a-z_]{1,64}',phase) and re.fullmatch(r'[A-Za-z]{1,64}',kind):
                    raise ValueError('installation denied at '+phase+' ('+kind+'); no secret values logged')
        except (json.JSONDecodeError,UnicodeError): pass
        raise DockerOperationError(completed)
    return completed.stdout


def write(path,value):
    fd=os.open(path,os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,'w') as stream:
        json.dump(value,stream,sort_keys=True);stream.write('\n');stream.flush();os.fsync(stream.fileno())


def private(path):
    info=path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_mode & 0o077 or info.st_uid!=os.getuid():
        raise ValueError('operator_owned_private_directory_required')


def read(path):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022: raise ValueError('unsafe_configuration_file')
        data=stream.read(65537)
    if len(data)>65536: raise ValueError('configuration_limit')
    from gabriel_provider_keys import unique
    return json.loads(data,object_pairs_hook=unique)


def backup_mac(manifest,keys):
    # Derive a key for the manifest only. The public keyring fingerprint is not a secret.
    ring=read(keys/'evidence'/'keyring.json')
    if ring.get('purpose')!='evidence-v1':
        raise ValueError('invalid_evidence_keyring')
    key=base64.b64decode(ring['keys'][ring['active']],validate=True)
    if len(key)!=32: raise ValueError('invalid_evidence_keyring')
    signing=hmac.digest(key,b'gabriel/backup/v2/manifest',sha256)
    data=json.dumps(manifest,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    return hmac.digest(signing,data,sha256).hex()


def verified_payload(path,expected,limit):
    # Restore precisely the checked bytes even if a file changes after preflight.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as stream:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise ValueError('regular_file_required')
        data=stream.read(limit+1)
    if len(data)>limit or sha256(data).hexdigest()!=expected:
        raise ValueError('backup_digest_mismatch')
    return data


@contextmanager
def checked_stream(path,expected=None):
    # A changed backup cannot replace verified bytes between preflight and
    # Docker reading stdin. Only the private temporary file is passed through.
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as source, TemporaryFile() as checked:
        info=os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=MAX_BACKUP_BYTES:
            raise ValueError('backup_file_limit')
        digest=sha256()
        for chunk in iter(lambda:source.read(1024*1024),b''):
            if checked.tell()+len(chunk)>info.st_size:
                raise ValueError('backup_digest_mismatch')
            digest.update(chunk)
            checked.write(chunk)
        if checked.tell()!=info.st_size or (expected is not None and not hmac.compare_digest(digest.hexdigest(),expected)):
            raise ValueError('backup_digest_mismatch')
        checked.seek(0)
        yield checked


def external(path):
    path=Path(path).absolute()
    if path!=path.resolve() or path==REPO or REPO in path.parents or '\n' in str(path) or '$' in str(path):
        raise ValueError('absolute_external_directory_without_links_required')
    return path


def prepare_tls(directory,image,*,database=False):
    directory.mkdir(mode=0o700)
    run(['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL','--security-opt','no-new-privileges',
        '--user',str(os.getuid())+':'+str(os.getgid()),'--mount','type=bind,src='+str(directory)+',dst=/tls',
        '--entrypoint','python',image,'-m','gabriel.identity.installation',
        'database-tls' if database else 'tls','--directory','/tls'])


def cleanup_incomplete_tls(directory,temporary,receipt_path,name,published):
    try:
        temporary.unlink(missing_ok=True)
    except BaseException:
        pass
    if published:
        return
    try:
        receipt=read(receipt_path)
    except FileNotFoundError:
        receipt={}
    except BaseException:
        return
    if type(receipt) is dict and receipt.get('directory')==name:
        return
    try:
        shutil.rmtree(directory,ignore_errors=True)
    except BaseException:
        pass


def publish_database_tls(root,image):
    if len(list(root.glob('database-tls-*')))>=16:
        raise ValueError('database_tls_history_limit_requires_operator_review')
    name='database-tls-'+uuid4().hex
    directory=root/name
    temporary=root/('pending-'+uuid4().hex+'.json')
    published=False
    try:
        prepare_tls(directory,image,database=True)
        fsync_directory(directory)
        write(temporary,{'directory':name})
        os.replace(temporary,root/DB_TLS_RECEIPT)
        published=True
        fsync_directory(root)
    except BaseException:
        cleanup_incomplete_tls(directory,temporary,root/DB_TLS_RECEIPT,name,published)
        raise


def publish_toolbus_tls(root):
    if len(list(root.glob('toolbus-tls-*')))>=16:
        raise ValueError('toolbus_tls_history_limit_requires_operator_review')
    name='toolbus-tls-'+uuid4().hex
    directory=root/name
    temporary=root/('pending-'+uuid4().hex+'.json')
    published=False
    try:
        toolbus_secrets(directory)
        fsync_directory(directory)
        write(temporary,{'directory':name})
        os.replace(temporary,root/TOOLBUS_TLS_RECEIPT)
        published=True
        fsync_directory(root)
    except BaseException:
        cleanup_incomplete_tls(directory,temporary,root/TOOLBUS_TLS_RECEIPT,name,published)
        raise


def publish_web_tls(root,image):
    if len(list(root.glob('web-tls-*')))>=16:
        raise ValueError('web_tls_history_limit_requires_operator_review')
    name='web-tls-'+uuid4().hex
    directory=root/name
    temporary=root/('pending-'+uuid4().hex+'.json')
    published=False
    try:
        prepare_tls(directory,image)
        fsync_directory(directory)
        write(temporary,{'directory':name})
        os.replace(temporary,root/WEB_TLS_RECEIPT)
        published=True
        fsync_directory(root)
    except BaseException:
        cleanup_incomplete_tls(directory,temporary,root/WEB_TLS_RECEIPT,name,published)
        raise


def fsync_directory(directory):
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try: os.fsync(fd)
    finally: os.close(fd)


def valid_provenance_fields(row):
    return ((row.get('source_commit') is None or re.fullmatch(r'[a-f0-9]{40}',row['source_commit']) is not None)
        and (row.get('source_tree_sha1') is None or re.fullmatch(r'[a-f0-9]{40}',row['source_tree_sha1']) is not None)
        and type(row.get('operator_supplied_image')) is bool
        and re.fullmatch(r'[a-f0-9]{64}',row.get('image_config_sha256','')) is not None
        and row.get('provenance_override') in PROVENANCE_OVERRIDES|{None})


def provenance_compatible(backup,config):
    if backup['image_config_sha256']!=config['image_config_sha256']:
        return False
    for key in ('source_commit','source_tree_sha1'):
        if backup[key] is not None and config[key] is not None and backup[key]!=config[key]:
            return False
    return True


def installation_preflight(root, port, image):
    """Inspect a proposed fresh setup without creating keys or starting services."""
    import socket
    issues = []

    def issue(code, guidance):
        issues.append(dict(code=code, guidance=guidance))

    if root.exists() or root.is_symlink():
        issue('target_exists', 'Choose a new directory or use status on the existing installation.')
    elif not root.parent.is_dir() or not os.access(root.parent, os.W_OK | os.X_OK):
        issue('parent_unavailable', 'Choose an existing, writable parent directory.')
    if not 1024 <= port <= 65535:
        issue('invalid_port', 'Choose a port from 1024 through 65535.')
    else:
        try:
            with socket.socket() as probe:
                probe.bind(('127.0.0.1', port))
        except OSError:
            issue('port_unavailable', 'Choose another loopback port with --port.')

    try:
        run(['docker', 'info', '--format', '{{.ServerVersion}}'], timeout=12)
    except (OSError, ValueError, subprocess.SubprocessError):
        issue('docker_unavailable', 'Start Docker Desktop and verify docker info.')
    try:
        version = run(['docker', 'compose', 'version', '--short'], timeout=12)
        if int(version.strip().lstrip(b'v').split(b'.')[0]) < 2:
            raise ValueError
    except (OSError, ValueError, subprocess.SubprocessError):
        issue('compose_unavailable', 'Install or enable Docker Compose v2 or newer.')

    if image is None:
        try:
            source_provenance()
        except (OSError, ValueError, subprocess.SubprocessError):
            issue('source_unverified', 'Use a clean Git checkout or a separately verified local image ID.')
    elif not any(i['code'] == 'docker_unavailable' for i in issues):
        try:
            validate_installation_image(image)
        except (OSError, ValueError, subprocess.SubprocessError, KeyError, TypeError, IndexError):
            issue('image_unavailable', 'Verify the local image ID, non-root user and database TLS label.')
    try:
        free_bytes = shutil.disk_usage(root.parent).free
    except OSError:
        free_bytes = None
    return dict(ready_for_prepare=not issues, issues=issues, production_admitted=False,
                parent_free_bytes=free_bytes,
                next_step=(issues[0]['guidance'] + ' Then repeat preflight.' if issues else
                           'Check Docker storage separately before running prepare on this target.'))


def prepare(root,port,image,*,allow_unverified_source=False):
    if root.exists() or type(port) is not int or not 1024<=port<=65535: raise ValueError('new_directory_and_local_port_required')
    run(['docker','info'])
    run(['docker','compose','version'])
    image,provenance=build_image(image,allow_unverified_source=allow_unverified_source)
    root.mkdir(mode=0o700)
    try:
        database_secrets(root/'database')
        keyring(root/'provider')
        keyring(root/'evidence',purpose='evidence-v1')
        prepare_tls(root/'tls',image)
        publish_toolbus_tls(root)
        publish_database_tls(root,image)
        manifest=dict(schema_version=2,purpose='gabriel-local-test-installation-v1',project='gabriel-install-'+uuid4().hex[:16],
            port=port,image=image,production_admitted=False,**provenance)
        write(root/'installation.json',manifest)
        return manifest
    except BaseException:
        shutil.rmtree(root,ignore_errors=True)
        raise


class Installation:
    def __init__(self,root):
        private(root)
        self.root=root
        self.config=read(root/'installation.json')
        c=self.config
        common_valid=(c.get('purpose')=='gabriel-local-test-installation-v1' and c.get('production_admitted') is False
            and re.fullmatch(r'gabriel-install-[a-f0-9]{16}',c.get('project','')) is not None
            and re.fullmatch(r'sha256:[a-f0-9]{64}',c.get('image','')) is not None
            and type(c.get('port')) is int and 1024<=c['port']<=65535)
        legacy_keys={'schema_version','purpose','project','port','image','source','production_admitted'}
        current_keys={'schema_version','purpose','project','port','image','production_admitted',*PROVENANCE_KEYS}
        legacy_valid=(set(c)==legacy_keys and c.get('schema_version')==1
            and re.fullmatch(r'[a-f0-9]{40}',c.get('source','')) is not None)
        current_valid=set(c)==current_keys and c.get('schema_version')==2 and valid_provenance_fields(c)
        if not common_valid or not (legacy_valid or current_valid):
            raise ValueError('invalid_installation')
        self.env=dict(os.environ,GABRIEL_INSTALL_ROOT=str(root),GABRIEL_INSTALL_PORT=str(c['port']),GABRIEL_INSTALL_IMAGE=c['image'],GABRIEL_HERMES_IMAGE=c['project']+'-hermes:local')
        self.configure_web_tls()
        self.configure_toolbus_tls()
        self.configure_database_tls()

    def configure_web_tls(self):
        expected={'ca.pem','server.pem','server.key'}
        try: receipt=read(self.root/WEB_TLS_RECEIPT)
        except FileNotFoundError:
            directory=self.root/'tls'
            generation=None
        else:
            if (type(receipt) is not dict or set(receipt)!={'directory'} or type(receipt['directory']) is not str
                    or re.fullmatch(r'web-tls-[0-9a-f]{32}',receipt['directory']) is None):
                raise ValueError('invalid_web_tls_receipt')
            directory=self.root/receipt['directory']
            generation=receipt['directory']
        private(directory)
        if set(p.name for p in directory.iterdir())!=expected:
            raise ValueError('invalid_web_tls_directory')
        self.env['GABRIEL_WEB_TLS_DIR']=str(directory)
        self.web_tls_generation=generation

    def configure_toolbus_tls(self):
        receipt=read(self.root/TOOLBUS_TLS_RECEIPT)
        if (type(receipt) is not dict or set(receipt)!={'directory'} or type(receipt['directory']) is not str
                or re.fullmatch(r'toolbus-tls-[0-9a-f]{32}',receipt['directory']) is None):
            raise ValueError('invalid_toolbus_tls_receipt')
        directory=self.root/receipt['directory']
        private(directory)
        names=set(p.name for p in directory.iterdir())
        legacy={'ca.pem','server.pem','server.key','token'}
        current={'ca.pem','hermes.pem','hermes.key','hermes.token','tools.pem','tools.key','tools.token'}
        if names not in (legacy,current):
            raise ValueError('invalid_toolbus_tls_directory')
        self.toolbus_tls_format='legacy' if names==legacy else 'current'
        self.env['GABRIEL_TOOLBUS_TLS_DIR']=str(directory)
        self.toolbus_tls=receipt

    def require_current_toolbus_tls(self):
        if self.toolbus_tls_format!='current':
            raise InstallationToolbusTlsRenewalRequired('legacy_toolbus_tls_renewal_required')

    def configure_database_tls(self):
        self.base_command=['docker','compose','--project-name',self.config['project'],'--file',str(COMPOSE)]
        try: receipt=read(self.root/DB_TLS_RECEIPT)
        except FileNotFoundError: receipt=None
        else:
            if type(receipt) is not dict or set(receipt)!={'directory'} or type(receipt['directory']) is not str or not re.fullmatch(r'database-tls-[0-9a-f]{32}',receipt['directory']):
                raise ValueError('invalid_database_tls_receipt')
            directory=self.root/receipt['directory']
            private(directory)
            self.env['GABRIEL_DB_TLS_DIR']=str(directory)
            self.env['GABRIEL_DB_TLS_GENERATION']=receipt['directory']
            self.base_command.extend(['--file',str(DB_TLS_COMPOSE)])
        self.database_tls=receipt is not None
        self.command=self.base_command.copy()

    def compose(self,*args,payload=None,output=None,timeout=None):
        return run(self.command+list(args),env=self.env,payload=payload,output=output,timeout=timeout)

    def check_network(self):
        name=self.config['project']+'-network-check'
        try:
            raw=self.compose('run','--rm','--no-deps','-T','--name',name,
                'network-check','-c',NETWORK_CHECK,timeout=30)
        except subprocess.TimeoutExpired:
            try: run(['docker','rm','--force',name],timeout=10)
            except (OSError,ValueError,subprocess.SubprocessError): pass
            raise InstallationNetworkError('probe_timeout') from None
        except DockerOperationError:
            raise InstallationNetworkError('probe_execution') from None
        try: report=json.loads(raw)
        except (ValueError,UnicodeError): raise InstallationNetworkError('invalid_probe_result') from None
        if (type(report) is not dict or set(report)!={'version','dns_resolves','tcp_reachable'}
                or report['version']!='gabriel-install-network-v1'
                or type(report['dns_resolves']) is not bool or type(report['tcp_reachable']) is not bool
                or (report['tcp_reachable'] and not report['dns_resolves'])):
            raise InstallationNetworkError('invalid_probe_result')
        if not report['dns_resolves']: raise InstallationNetworkError('database_dns')
        if not report['tcp_reachable']: raise InstallationNetworkError('database_tcp')
        return report

    def operator(self,command,payload=None):
        raw=self.compose('run','--rm','--no-deps','-T','operator',command,
            payload=json.dumps(payload).encode() if payload is not None else None)
        value=json.loads(raw)
        if value.get('status')!='ok': raise ValueError('operator_operation_denied')
        return value['result']

    def configure_oidc(self,settings_path):
        self.command=self.base_command.copy()
        info=settings_path.stat(follow_symlinks=False)
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode & 0o077:
            raise ValueError('private_operator_owned_oidc_settings_required')
        settings=read(settings_path)
        if not isinstance(settings,dict):raise ValueError('invalid_oidc_settings_file')
        return self.operator('oidc-config',dict(port=self.config['port'],settings=settings))

    def require_database_tls(self):
        if not self.database_tls:
            raise InstallationDatabaseTlsRequired('database_tls_rebuild_required')

    def start_db(self):
        self.require_database_tls()
        self.compose('up','-d','--wait','identity-db')

    def stop_entry(self):
        self.compose('stop','local-entry','workbench')
        run(self.base_command+['--file',str(REPO/'compose.gabriel-specialist-ai.yml'),'stop','ai-egress-proxy'],env=self.env,timeout=30)

    def stop(self):
        self.stop_entry()
        try:
            if self.database_tls:
                self.start_db()
                self.operator('revoke')
        finally: self.compose('stop','hermes','investigation-tools','identity-db')

    def attach_local_team(self, directory):
        root=external(directory)
        private(root)
        if root==self.root or self.root in root.parents or root in self.root.parents:
            raise ValueError("team_queue_must_be_separate")
        for name in ("priority","reviews"):
            private(root/name)
            if any((root/name).iterdir()):
                raise ValueError("team_queue_not_empty")
        fd=os.open(root/"ready",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        try:
            info=os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_uid!=os.getuid() or info.st_mode & 0o077
                    or os.read(fd,64)!=b"gabriel-native-team-v1"):
                raise ValueError("team_not_ready")
            try:
                fcntl.flock(fd,fcntl.LOCK_SH|fcntl.LOCK_NB)
            except BlockingIOError:
                pass
            else:
                raise ValueError("team_not_running")
        finally:
            os.close(fd)
        self.env.update(GABRIEL_HERMES_QUEUE=str(root/"priority"),GABRIEL_DEVICE_QUEUE=str(root/"reviews"))
        for overlay in ("compose.gabriel-local-hermes.yml","compose.gabriel-device-review.yml"):
            self.command.extend(["--file",str(REPO/overlay)])

    def open(self,password,*,ai_egress=False,username=None,identity_mode='local',oidc_setup=False,local_team=None):
        if type(ai_egress) is not bool:raise ValueError('invalid_ai_egress_option')
        self.require_current_toolbus_tls()
        if identity_mode not in {'local','oidc'} or type(oidc_setup) is not bool or (oidc_setup and identity_mode!='local'):
            raise ValueError('invalid_identity_mode')
        self.command=self.base_command.copy()
        self.env['GABRIEL_IDENTITY_MODE']=identity_mode
        if oidc_setup or identity_mode=='oidc':
            self.env['GABRIEL_OIDC_SETTINGS_FILE']='/var/lib/gabriel-workbench/oidc-settings.json'
        else:
            self.env.pop('GABRIEL_OIDC_SETTINGS_FILE',None)
        if local_team is not None:
            if ai_egress:
                raise ValueError("local_team_requires_offline_mode")
            self.attach_local_team(local_team)
        if ai_egress:self.command.extend(['--file',str(REPO/'compose.gabriel-specialist-ai.yml')])
        if oidc_setup or identity_mode=='oidc':
            self.operator('oidc-check',{'port':self.config['port']})
        self.stop_entry()
        self.start_db()
        self.check_network()
        payload=dict(password=password,port=self.config['port'])
        if username is not None:payload['username']=username
        ticket=self.operator('open',payload)
        self.compose('build','hermes')
        self.compose('up','-d','--wait','--force-recreate','workbench','local-entry')
        return dict(endpoint='https://localhost:'+str(self.config['port'])+'/claim',ai_egress=ai_egress,**ticket)

    def backup(self,destination):
        started=monotonic()
        self.require_database_tls()
        if destination.exists(): raise ValueError('new_backup_directory_required')
        destination.mkdir(mode=0o700)
        try:
            self.stop_entry()
            self.start_db()
            self.operator('revoke')
            receipt=self.operator('receipt')
            snapshot_at=datetime.now(timezone.utc).isoformat()
            with (destination/'database.dump').open('xb') as stream:
                self.compose('exec','-T','identity-db','pg_dump','-U','postgres','-d','gabriel','--format=custom',output=stream)
            with (destination/'evidence.tar.gz').open('xb') as stream:
                # The shell-free image has no tar executable. USTAR keeps the
                # flat headers required by the bounded evidence reader.
                archive_program = (
                    "import sys, tarfile\n"
                    "with tarfile.open(fileobj=sys.stdout.buffer, mode='w|gz', "
                    "format=tarfile.USTAR_FORMAT) as archive:\n"
                    "    archive.add('/var/lib/gabriel-evidence', arcname='.')\n"
                )
                self.compose('run','--rm','--no-deps','-T','--entrypoint','python',
                             'operator','-c',archive_program,output=stream)
            archive=validate_backup_files(destination)
            common=dict(snapshot_at=snapshot_at,image=self.config['image'],
                identity=receipt,files={name:digest(destination/name) for name in ('database.dump','evidence.tar.gz')},
                key_fingerprints={name:digest(self.root/name/'keyring.json') for name in ('provider','evidence')})
            if self.config['schema_version']==2:
                provenance={key:self.config[key] for key in PROVENANCE_KEYS}
                manifest=dict(schema_version=3,purpose='gabriel-quiesced-test-backup-v3',**common,**provenance)
            else:
                manifest=dict(schema_version=2,purpose='gabriel-quiesced-test-backup-v2',source=self.config['source'],**common)
            manifest['manifest_hmac_sha256']=backup_mac(manifest,self.root)
            write(destination/'backup.json',manifest)
            fsync_directory(destination)
            return {'backup_complete':True,'workbench_stopped':True,'keys_included':False,
                'measurement':dict(scope='successful_local_backup',snapshot_at=snapshot_at,
                    manifest_sha256=digest(destination/'backup.json'),elapsed_seconds=round(monotonic()-started,3),
                    database_dump_bytes=(destination/'database.dump').stat().st_size,
                    evidence_archive_bytes=(destination/'evidence.tar.gz').stat().st_size,
                    evidence_objects=archive['evidence_objects'],expanded_evidence_bytes=archive['expanded_bytes'])}
        except BaseException:
            shutil.rmtree(destination,ignore_errors=True)
            raise


    def renew_database_tls(self):
        self.require_database_tls()
        image=self.config['image']
        validate_installation_image(image)
        self.stop_entry()
        self.compose('stop','identity-db')
        publish_database_tls(self.root,image)
        self.configure_database_tls()
        try: self.start_db()
        finally: self.compose('stop','identity-db')
        return {'database_tls_renewed':True,'services_stopped':True,'requires_fresh_login':True}

    def renew_toolbus_tls(self):
        publish_toolbus_tls(self.root)
        self.configure_toolbus_tls()
        self.stop_entry()
        self.compose('stop','hermes','investigation-tools')
        return {'toolbus_tls_renewed':True,'services_stopped':True,'requires_fresh_login':True}

    def renew_web_tls(self):
        image=self.config['image']
        validate_installation_image(image)
        self.stop_entry()
        publish_web_tls(self.root,image)
        self.configure_web_tls()
        return {'web_tls_renewed':True,'services_stopped':True,'requires_fresh_login':True,'browser_trust_update_required':True}

    def rebuild(self,backup,image=None,*,allow_unverified_source=False):
        if backup.exists(): raise ValueError('new_backup_directory_required')
        if len(list(self.root.glob('rebuild-*.json')))>=32:
            raise ValueError('rebuild_history_limit_requires_operator_review')
        candidate,provenance=build_image(image,allow_unverified_source=allow_unverified_source)
        readiness=json.loads(run(['docker','run','--rm','--network','none','--read-only','--cap-drop','ALL',
            '--security-opt','no-new-privileges','--entrypoint','python',candidate,
            '-m','gabriel.identity.gateway_cli','ai-readiness','--ai-model','openai/gpt-oss-120b']))
        if readiness.get('projection_version')!='browser-candidate-ai-v1':
            raise ValueError('browser_ai_installation_image_required')
        new=dict(schema_version=2,purpose=self.config['purpose'],project=self.config['project'],port=self.config['port'],
            image=candidate,production_admitted=False,**provenance)
        before=self
        if not self.database_tls:
            self.stop()
            publish_database_tls(self.root,candidate)
            before=Installation(self.root)
        before.backup(backup)
        previous=read(backup/'backup.json')
        record=self.root/('rebuild-'+uuid4().hex+'.json')
        write(record,dict(previous=self.config,candidate=new,backup=str(backup),automatic_rollback=False))
        temporary=self.root/('pending-'+uuid4().hex+'.json')
        write(temporary,new)
        os.replace(temporary,self.root/'installation.json')
        parent=os.open(self.root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try: os.fsync(parent)
        finally: os.close(parent)
        rebuilt=Installation(self.root)
        rebuilt.start_db()
        rebuilt.check_network()
        program="""import os,json
from gabriel.identity.cli import read_secret
from gabriel.identity.service import migrate
migrate(read_secret(os.environ['GABRIEL_MIGRATION_DSN_FILE']))
print(json.dumps({'migrated':True}))
"""
        migrated=json.loads(rebuilt.compose('run','--rm','--no-deps','-T','--entrypoint','python','operator','-c',program))
        if migrated!={'migrated':True} or rebuilt.operator('receipt')!=previous['identity']:
            raise ValueError('rebuild_identity_verification_failed')
        if any(digest(self.root/name/'keyring.json')!=value for name,value in previous['key_fingerprints'].items()):
            raise ValueError('rebuild_key_identity_changed')
        return dict(rebuilt=True,image=candidate,source_commit=new['source_commit'],source_tree_sha1=new['source_tree_sha1'],
            operator_supplied_image=new['operator_supplied_image'],image_config_sha256=new['image_config_sha256'],
            provenance_override=new['provenance_override'],backup=str(backup),
            original_identity_retained=True,original_keys_retained=True,requires_fresh_login=True,
            production_admitted=False,browser_ai=readiness)

    def _checked_backup(self,backup,keys,legacy_manifest_sha256,*,inventory=None):
        private(backup);private(keys)
        manifest=read(backup/'backup.json')
        version=manifest['schema_version']
        if self.config['schema_version']==2:
            fields={'schema_version','purpose','image','identity','files','key_fingerprints',*PROVENANCE_KEYS}
            versions=(3,)
            provenance_match=valid_provenance_fields(manifest) and provenance_compatible(manifest,self.config)
        else:
            fields={'schema_version','purpose','image','source','identity','files','key_fingerprints'}
            versions=(1,2)
            provenance_match=manifest.get('source')==self.config['source']
        if version in (2,3):
            fields.update(('snapshot_at','manifest_hmac_sha256'))
        if (type(version) is not int or version not in versions or set(manifest)!=fields
                or manifest['purpose']!='gabriel-quiesced-test-backup-v'+str(version)
                or manifest['image']!=self.config['image'] or not provenance_match
                or set(manifest['files'])!={'database.dump','evidence.tar.gz'} or set(manifest['key_fingerprints'])!={'provider','evidence'}):
            raise ValueError('matching_source_backup_required')
        for name,value in manifest['key_fingerprints'].items():
            if digest(keys/name/'keyring.json')!=value: raise ValueError('original_keys_required')
        age=None
        if version in (2,3):
            mac=manifest.pop('manifest_hmac_sha256')
            if (legacy_manifest_sha256 is not None or type(mac) is not str
                    or not hmac.compare_digest(mac,backup_mac(manifest,keys))):
                raise ValueError('invalid_backup_authentication')
            snapshot=datetime.fromisoformat(manifest['snapshot_at'])
            if snapshot.utcoffset() is None: raise ValueError('invalid_backup_time')
            age=(datetime.now(timezone.utc)-snapshot).total_seconds()
            if age<0: raise ValueError('backup_time_in_future')
        else:
            # Old backups have no MAC. Require a digest kept outside the backup.
            if not legacy_manifest_sha256: raise ValueError('legacy_backup_origin_required')
            raw=verified_payload(backup/'backup.json',legacy_manifest_sha256,65536)
            if json.loads(raw)!=manifest: raise ValueError('legacy_backup_manifest_changed')
        for name,value in manifest['files'].items():
            if not 0<(backup/name).lstat().st_size<=MAX_BACKUP_BYTES or digest(backup/name)!=value:
                raise ValueError('backup_digest_mismatch')
        archive=validate_backup_files(backup,inventory=inventory,expected=manifest['files']['evidence.tar.gz'])
        details={}
        if version==3:
            details['backup_provenance']={key:manifest[key] for key in PROVENANCE_KEYS}
        return manifest,dict(snapshot_age_seconds=None if age is None else round(age,3),
            authentication='evidence_key_hmac_v2' if version in (2,3) else 'external_manifest_digest_v1',
            **details,
            database_dump_bytes=(backup/'database.dump').stat().st_size,
            evidence_archive_bytes=(backup/'evidence.tar.gz').stat().st_size,
            evidence_objects=archive['evidence_objects'],expanded_evidence_bytes=archive['expanded_bytes'])

    def verify_backup(self,backup,keys,*,legacy_manifest_sha256=None):
        _,details=self._checked_backup(backup,keys,legacy_manifest_sha256)
        return dict(backup_verified=True,restore_performed=False,measurement=details)

    def assess_backup(self,backup):
        self.require_database_tls()
        objects=[]
        manifest,details=self._checked_backup(backup,self.root,None,inventory=objects)
        coverage=self.operator('backup-coverage',dict(identity=manifest['identity'],objects=objects,
                                                     snapshot_at=manifest['snapshot_at']))
        return dict(coverage=coverage,snapshot_at=manifest['snapshot_at'],measurement=details,
                    files=manifest['files'],restore_performed=False,deletion_performed=False)

    def restore(self,backup,keys,*,legacy_manifest_sha256=None):
        started=monotonic()
        self.require_database_tls()
        # No service or volume may already exist in a fresh restore target.
        if self.compose('ps','--all','--quiet').strip() or run(['docker','volume','ls','-q','--filter','label=com.docker.compose.project='+self.config['project']]).strip():
            raise ValueError('fresh_restore_target_required')
        manifest,details=self._checked_backup(backup,keys,legacy_manifest_sha256)
        try:
            for name in ('provider','evidence'):
                key_bytes=verified_payload(keys/name/'keyring.json',manifest['key_fingerprints'][name],65536)
                target=self.root/name/'keyring.json'
                target.chmod(0o600)
                try:
                    with target.open('wb') as stream: stream.write(key_bytes)
                finally: target.chmod(0o444)
            self.start_db()
            self.check_network()
            with checked_stream(backup/'database.dump',manifest['files']['database.dump']) as payload:
                self.compose('exec','-T','identity-db','pg_restore','-U','postgres','--dbname=gabriel','--exit-on-error','--single-transaction',payload=payload)
            with checked_stream(backup/'evidence.tar.gz',manifest['files']['evidence.tar.gz']) as payload:
                raw=self.compose('run','--rm','--no-deps','-T','operator','restore-objects',payload=payload)
            receipt=json.loads(raw)
            if receipt.get('status')!='ok' or receipt.get('result',{}).get('restored_objects')!=details['evidence_objects']:
                raise ValueError('object_restore_denied')
            self.operator('restore-receipt',manifest['identity'])
            return {'restored':True,'requires_fresh_login':True,'production_admitted':False,
                'recovery_measurement':dict(scope='successful_local_fresh_restore',elapsed_seconds=round(monotonic()-started,3),**details)}
        except BaseException:
            try:
                self.compose('down','--volumes','--remove-orphans')
            except BaseException:
                pass
            raise


def git_output(*arguments):
    completed=subprocess.run(['git',*arguments],cwd=REPO,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=False,timeout=10)
    if completed.returncode: raise ValueError('git_source_unavailable')
    return completed.stdout.decode().strip()


def source_provenance(allow_unverified_source=False):
    try:
        commit=git_output('rev-parse','HEAD')
        if re.fullmatch(r'[a-f0-9]{40}',commit) is None: raise ValueError('invalid_git_source')
        status=git_output('status','--porcelain=v1','--untracked-files=all')
    except (OSError,ValueError,subprocess.SubprocessError):
        if not allow_unverified_source:
            raise InstallationUnverifiedSourceRequired('unknown_source_provenance') from None
        return dict(source_commit=None,source_tree_sha1=None,provenance_override='unknown_source_accepted')
    if status:
        if not allow_unverified_source:
            raise InstallationUnverifiedSourceRequired('uncommitted_source_provenance')
        return dict(source_commit=commit,source_tree_sha1=None,provenance_override='uncommitted_source_accepted')
    tree=git_output('rev-parse','HEAD^{tree}')
    if re.fullmatch(r'[a-f0-9]{40}',tree) is None: raise ValueError('invalid_git_source_tree')
    return dict(source_commit=commit,source_tree_sha1=tree,provenance_override=None)


def validate_installation_image(image):
    if re.fullmatch(r'sha256:[a-f0-9]{64}',image or '') is None: raise ValueError('exact_local_image_id_required')
    inspected=json.loads(run(['docker','image','inspect',image]))[0]
    config=inspected.get('Config')
    if type(config) is not dict: raise ValueError('invalid_image_configuration')
    if config['User']!='10001:10001': raise ValueError('non_root_image_required')
    if (config.get('Labels') or {}).get('org.gabriel.installation-db-tls')!='v1':
        raise InstallationDatabaseTlsRequired('database_tls_image_required')
    encoded=json.dumps(config,sort_keys=True,separators=(',',':'),allow_nan=False).encode()
    return sha256(encoded).hexdigest()


def build_image(image=None,*,allow_unverified_source=False):
    if image is None:
        provenance=source_provenance(allow_unverified_source)
        image=run(['docker','build','--quiet','-f','gabriel/identity/Dockerfile','--target','production','.']).decode().strip().splitlines()[-1]
        if source_provenance(allow_unverified_source)!=provenance:
            raise ValueError('source_changed_during_build')
        operator_supplied=False
    else:
        provenance=dict(source_commit=None,source_tree_sha1=None,provenance_override=None)
        operator_supplied=True
    config_digest=validate_installation_image(image)
    provenance.update(operator_supplied_image=operator_supplied,image_config_sha256=config_digest)
    return image,provenance


def digest(path):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode): raise ValueError('regular_file_required')
    value=sha256()
    with path.open('rb') as stream:
        for block in iter(lambda:stream.read(1024*1024),b''): value.update(block)
    return value.hexdigest()


def validate_backup_files(directory,*,inventory=None,expected=None):
    for name in ('database.dump','evidence.tar.gz'):
        info=(directory/name).lstat()
        if not stat.S_ISREG(info.st_mode) or not 0<info.st_size<=MAX_BACKUP_BYTES:
            raise ValueError('test_backup_file_limit')
    with checked_stream(directory/'evidence.tar.gz',expected) as checked:
        objects,expanded=evidence_inventory(checked)
    if inventory is not None:
        inventory.extend(objects)
    return {'evidence_objects':len(objects),'expanded_bytes':expanded}


def password(args):
    prompt=('Create your Gabriel owner password (minimum 16 characters): '
        if args.command=='initialize' else 'Enter your Gabriel owner password: ')
    if args.password_file:
        path=Path(args.password_file)
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,'rb') as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o077: raise ValueError('private_password_file_required')
            raw=stream.read(1025)
        if len(raw)>1024: raise ValueError('password_limit')
        return raw.decode().removesuffix('\n')
    return getpass.getpass(prompt)


def launch_workbench(result):
    endpoint=result.get('endpoint') if isinstance(result,dict) else None
    if not isinstance(endpoint,str) or not endpoint.startswith('https://localhost:'):
        return
    match=re.search(r'gwt1_[A-Za-z0-9_-]{43}',json.dumps(result))
    if match:
        ticket=match.group(0)
        if sys.platform=='darwin': commands=[['pbcopy']]
        elif os.name=='nt': commands=[['clip.exe']]
        else: commands=[['wl-copy'],['xclip','-selection','clipboard'],['xsel','--clipboard','--input']]
        for command in commands:
            try:
                subprocess.run(command,input=ticket.encode(),stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,check=True,timeout=3)
                print('Access ticket copied. Use “Paste ticket” in the Gabriel browser page.',file=sys.stderr)
                break
            except (OSError,subprocess.SubprocessError):
                continue
    print('Opening the Gabriel workbench in your browser…',file=sys.stderr)
    try:
        webbrowser.open(endpoint)
    except (OSError,webbrowser.Error):
        print('Open the displayed local workbench endpoint in your browser.',file=sys.stderr)


NETWORK_REPAIR = {
    'database_dns': 'Check that identity-db is running on the same internal Compose network. Repeat diagnose after restoring Docker DNS.',
    'database_tcp': 'Check database health and startup logs locally. Repeat diagnose when PostgreSQL is ready. Keep port 5432 private.',
    'probe_timeout': 'Check Docker resource pressure with monitor. Retry diagnose after the daemon responds.',
    'probe_execution': 'Check the local image and Docker daemon with status before repeating diagnose.',
    'invalid_probe_result': 'Verify image provenance and controller compatibility before using this installation.',
}


def health_alerts(metrics, warn_percent):
    """Only named aggregate gauges reach diagnostics. Never include database or Docker output."""
    alerts = []
    for key, guidance in (
        ('database_connections', 'Check idle clients and concurrent jobs before raising connection limits.'),
        ('database_storage', 'Check database growth and retain a verified backup before maintenance.'),
        ('evidence_storage', 'Review evidence growth, holds and backups. Never remove object files manually.'),
        ('controller_storage', 'Review local backup space and free unrelated disk space.'),
        ('container_memory', 'Review container limits and concurrent investigations.'),
        ('container_cpu', 'Compare sustained CPU load with the allocated cores and stagger batch jobs.'),
    ):
        value = metrics.get(key)
        if value is not None and (not math.isfinite(value) or value<0):
            value = None
        if value is None or value >= warn_percent:
            alerts.append(dict(metric=key, reason='unavailable' if value is None else 'threshold', guidance=guidance))
    return alerts


def monitor(installation, warn_percent):
    """Sample a running project without starting stopped services or querying tenant data."""
    def disk(usage):
        return round(100 * usage.used / usage.total, 2)

    metrics = dict(controller_storage=disk(shutil.disk_usage(installation.root)))
    failures = (OSError, ValueError, subprocess.SubprocessError, RuntimeError, TypeError,
                IndexError, KeyError, ZeroDivisionError)
    try:
        raw = installation.compose('exec','-T','identity-db','psql','-XAt','-U','postgres','-d','gabriel','-c',
            "SELECT count(*), current_setting('max_connections'), pg_database_size(current_database()) "
            "FROM pg_stat_activity WHERE backend_type='client backend'", timeout=15)
        clients, limit, size = map(int, raw.strip().split(b'|'))
        metrics.update(database_connections=round(100*clients/limit, 2),
                       connected_clients=clients, max_connections=limit, database_bytes=size)
        usage = installation.compose('exec','-T','identity-db','df','-Pk','/var/lib/postgresql/data',timeout=15)
        metrics['database_storage'] = int(usage.splitlines()[-1].split()[4].rstrip(b'%'))
    except failures:
        pass
    try:
        program = ("import os,shutil; d=shutil.disk_usage(os.environ['GABRIEL_EVIDENCE_ROOT']); "
                   "print(round(100*d.used/d.total,2))")
        raw = installation.compose('run','--rm','--no-deps','-T','--entrypoint','python',
                                   'operator','-c',program,timeout=45)
        metrics['evidence_storage'] = float(raw.strip())
    except failures:
        pass
    try:
        ids = installation.compose('ps', '--quiet', timeout=15).decode().split()
        if ids and all(re.fullmatch('[a-f0-9]{12,64}', item) for item in ids):
            stats = run(['docker','stats','--no-stream','--format','{{.CPUPerc}} {{.MemPerc}}',*ids],timeout=25)
            pairs = [[float(v.rstrip(b'%')) for v in row.split()] for row in stats.splitlines()]
            if len(pairs) == len(ids):
                metrics.update(container_cpu=max(p[0] for p in pairs),container_memory=max(p[1] for p in pairs))
    except failures:
        pass
    alerts = health_alerts(metrics, warn_percent)
    return dict(metrics=metrics,alerts=alerts,threshold_percent=warn_percent,production_admitted=False)


def record_health(installation, sample):
    """Update only the last alert state while holding the installer operation lock."""
    root = installation.root
    path = root / 'monitor-state.json'
    active = {item['metric']:item['reason'] for item in sample['alerts']}
    prior = {}
    reset = False
    try:
        old = read(path)
    except FileNotFoundError:
        pass
    else:
        names = {item['metric'] for item in health_alerts({}, 100)}
        if (not isinstance(old,dict) or set(old) != {'version','project','checked_at','threshold_percent','active'}
                or type(old['version']) is not int or old['version'] != 1
                or type(old['project']) is not str or not old['project']
                or type(old['threshold_percent']) is not int or not 1<=old['threshold_percent']<=100
                or type(old['checked_at']) is not str or not isinstance(old['active'],dict)
                or not set(old['active']) <= names
                or any(value not in ('threshold','unavailable') for value in old['active'].values())):
            raise ValueError('invalid_health_state')
        if datetime.fromisoformat(old['checked_at']).tzinfo is None:
            raise ValueError('invalid_health_state')
        # Raising the threshold or replacing the project must never imply recovery.
        reset = (old.get('threshold_percent') != sample['threshold_percent'] or
                 old.get('project') != installation.config['project'])
        if not reset:
            prior = old['active']
    checked = datetime.now(timezone.utc).isoformat()
    result = dict(checked_at=checked,baseline_reset=reset,opened=sorted(active.keys()-prior.keys()),
                  recovered=sorted(prior.keys()-active.keys()),
                  ongoing=sorted(active.keys() & prior.keys()))
    pending = root / ('monitor-'+uuid4().hex+'.tmp')
    try:
        write(pending,dict(version=1,project=installation.config['project'],checked_at=checked,
                           threshold_percent=sample['threshold_percent'],active=active))
        os.replace(pending,path)
        fsync_directory(root)
    finally:
        pending.unlink(missing_ok=True)
    return result


def valid_duration(value):
    return type(value) in (int, float) and value >= 0 and (type(value) is int or math.isfinite(value))


def recovery_gate(result):
    status = result.get('recovery_measurement', result.get('measurement', {}))
    checks = [status[k]['status'] for k in ('snapshot_age_target','restore_duration_target') if k in status]
    return bool(checks) and all(value == 'within' for value in checks)


def compare_recovery_targets(result,args):
    measurement=result.get('recovery_measurement',result.get('measurement',{}))
    for flag,field,label in ((args.max_snapshot_minutes,'snapshot_age_seconds','snapshot_age'),
                             (args.max_restore_minutes,'elapsed_seconds','restore_duration')):
        if flag is None: continue
        seconds=measurement.get(field)
        if not valid_duration(seconds):
            measurement[field] = None
        measurement[label+'_target']=dict(minutes=flag,
            status='unavailable' if not valid_duration(seconds) else 'within' if seconds<=flag*60 else 'exceeded')


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('command',choices=('preflight','prepare','initialize','configure-oidc','open','status','stop','backup','verify-backup','assess-backup','restore','rebuild','renew-database-tls','renew-toolbus-tls','renew-web-tls','diagnose','monitor'))
    parser.add_argument('directory')
    parser.add_argument('--port',type=int,default=8444)
    parser.add_argument('--image')
    parser.add_argument('--allow-unverified-source',action='store_true',help='Permit a local build when Git cannot prove a clean exact source; the override is recorded')
    parser.add_argument('--organization',default='Gabriel private lab')
    parser.add_argument('--username')
    parser.add_argument('--password-file')
    parser.add_argument('--backup')
    parser.add_argument('--keys-from')
    parser.add_argument('--legacy-manifest-sha256',help='Previously trusted backup.json digest for a legacy v1 backup only')
    parser.add_argument('--max-snapshot-minutes',type=int,help='Compare snapshot age with this target during verification or restore')
    parser.add_argument('--max-restore-minutes',type=int,help='Compare local restore duration with this target')
    parser.add_argument('--local-team',help='Attach a running offline team using its private queue root')
    parser.add_argument('--ai-egress',action='store_true',help='Allow the opened workbench to reach its fixed AI provider; requires qualified configuration and own key')
    parser.add_argument('--settings-file',help='Private JSON settings file for configure-oidc')
    parser.add_argument('--identity-mode',choices=('local','oidc'),default='local',help='Use local pilot accounts or require OIDC for workbench sign-in')
    parser.add_argument('--oidc-setup',action='store_true',help='Open local sign-in with OIDC member-linking enabled before switching to OIDC mode')
    parser.add_argument('--warn-percent', type=int, help='Alert threshold for monitor, default 85')
    parser.add_argument('--enforce-targets', action='store_true', help='Exit 2 after measurement if recovery targets are exceeded or unavailable')
    args=parser.parse_args()
    if args.warn_percent is not None and (args.command!='monitor' or not 1<=args.warn_percent<=100):
        parser.error('--warn-percent requires monitor and 1..100')
    if args.enforce_targets and args.max_snapshot_minutes is None and args.max_restore_minutes is None:
        parser.error('--enforce-targets requires recovery thresholds')
    os.umask(0o077)
    started=monotonic()
    def denied(result):
        if args.command in {'backup','restore','verify-backup','assess-backup','rebuild'}:
            result['failed_operation']=dict(operation=args.command,elapsed_seconds=round(monotonic()-started,3))
        print(json.dumps(result))
        return 1
    try:
        if any(v is not None and v<1 for v in (args.max_snapshot_minutes,args.max_restore_minutes)):
            raise ValueError('invalid_recovery_target')
        if args.max_restore_minutes is not None and args.command!='restore':
            raise ValueError('restore_target_only_for_restore')
        if ((args.max_snapshot_minutes is not None or args.legacy_manifest_sha256 is not None)
                and args.command not in {'verify-backup','restore'}):
            raise ValueError('backup_check_only')
        if args.allow_unverified_source and args.command not in {'prepare','rebuild'}:
            raise ValueError('source_override_only_for_prepare_or_rebuild')
        if args.local_team and (args.command!='open' or args.ai_egress):
            raise ValueError("local_team_only_for_offline_open")
        if args.ai_egress and args.command!='open':raise ValueError('ai_egress_only_for_open')
        if args.settings_file and args.command!='configure-oidc':raise ValueError('settings_file_only_for_oidc_configuration')
        if args.command=='configure-oidc' and not args.settings_file:raise ValueError('oidc_settings_file_required')
        if args.identity_mode!='local' and args.command!='open':raise ValueError('identity_mode_only_for_open')
        if args.oidc_setup and args.command!='open':raise ValueError('oidc_setup_only_for_open')
        root=external(args.directory)
        if args.command=='preflight':
            result=installation_preflight(root,args.port,args.image)
            if result['issues']:
                return denied(dict(status='denied',code='preflight_failed',result=result))
        elif args.command=='prepare': result=prepare(root,args.port,args.image,allow_unverified_source=args.allow_unverified_source)
        else:
            private(root)
            fd=os.open(root/'operation.lock',os.O_WRONLY|os.O_CREAT|os.O_NOFOLLOW,0o600)
            with os.fdopen(fd,'a') as lock:
                fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
                installation=Installation(root)
                if args.command=='initialize':
                    installation.start_db()
                    installation.check_network()
                    secret=password(args)
                    result=installation.operator('initialize',dict(organization=args.organization,username=args.username or 'owner',password=secret))
                elif args.command=='monitor':
                    result=monitor(installation,args.warn_percent or 85)
                    result['transitions']=record_health(installation,result)
                    if result['alerts']:
                        print(json.dumps(dict(status='alert',result=result)))
                        return 2
                elif args.command=='diagnose':
                    installation.start_db()
                    result=dict(network=installation.check_network(),production_admitted=False)
                elif args.command=='configure-oidc':
                    result=installation.configure_oidc(external(args.settings_file))
                elif args.command=='open':
                    installation.require_database_tls()
                    secret=password(args)
                    print('Starting Gabriel workbench; this can take a few minutes…',file=sys.stderr)
                    result=installation.open(secret,ai_egress=args.ai_egress,username=args.username,
                        identity_mode=args.identity_mode,oidc_setup=args.oidc_setup,local_team=args.local_team)
                elif args.command=='status':
                    raw=installation.compose('ps','--all','--format','json').decode().strip()
                    rows=json.loads(raw) if raw.startswith('[') else [json.loads(line) for line in raw.splitlines()]
                    result=dict(services=rows,production_admitted=False)
                elif args.command=='stop': installation.stop();result={'stopped':True,'volumes_retained':True}
                elif args.command=='backup': result=installation.backup(external(args.backup))
                elif args.command=='assess-backup': result=installation.assess_backup(external(args.backup))
                elif args.command=='rebuild': result=installation.rebuild(external(args.backup),args.image,allow_unverified_source=args.allow_unverified_source)
                elif args.command=='renew-database-tls': result=installation.renew_database_tls()
                elif args.command=='renew-toolbus-tls': result=installation.renew_toolbus_tls()
                elif args.command=='renew-web-tls': result=installation.renew_web_tls()
                else:
                    action=installation.verify_backup if args.command=='verify-backup' else installation.restore
                    result=action(external(args.backup),external(args.keys_from),
                                  legacy_manifest_sha256=args.legacy_manifest_sha256)
                    compare_recovery_targets(result,args)
                    if args.enforce_targets and not recovery_gate(result):
                        print(json.dumps(dict(status='target_missed',result=result,
                            guidance='Keep the recovered project isolated. Review snapshot age and recovery time before promotion.')))
                        return 2
        print(json.dumps({'status':'ok','result':result}))
        if args.command=='open': launch_workbench(result)
        return 0
    except InstallationDatabaseTlsRequired as exc:
        return denied({'status':'denied','code':str(exc),'guidance':'Rebuild the installation with a current image or prepare a fresh lab.'})
    except InstallationToolbusTlsRenewalRequired as exc:
        return denied({'status':'denied','code':str(exc),'guidance':'Run renew-toolbus-tls for this installation, then open it again.'})
    except InstallationUnverifiedSourceRequired as exc:
        return denied({'status':'denied','code':str(exc),'guidance':'Use a clean checked-out source revision, or pass --allow-unverified-source after reviewing the unverified build provenance.'})
    except InstallationNetworkError as exc:
        phase = exc.phase if isinstance(exc.phase,str) and exc.phase in NETWORK_REPAIR else 'unknown'
        return denied({'status':'denied','code':'installation_network_check_failed','phase':phase,
            'probe_uses_credentials':False,'guidance':NETWORK_REPAIR.get(phase,'Inspect Docker networking and retry diagnose. Keep internal networks private.')})
    except (OSError,ValueError,TypeError,KeyError,RuntimeError,subprocess.SubprocessError) as exc:
        result={'status':'denied','code':'installation_command_failed; existing state retained for inspection'}
        if args.command in {'prepare','preflight'} and str(exc)=='absolute_external_directory_without_links_required':
            return denied(dict(status='denied',code='invalid_installation_path',
                guidance='Choose a directory outside the checkout without symbolic links, newlines or dollar signs.'))
        if args.command=='prepare':
            if str(exc)=='new_directory_and_local_port_required':
                return denied(dict(status='denied',code='new_directory_and_local_port_required',
                    guidance='Run preflight with a fresh directory and a port from 1024 through 65535.'))
            result['code']='installation_setup_failed'
            result['guidance']='Cleanup of the new partial installation directory was attempted. Check the target path before retrying.'
        elif args.command=='backup':
            result['guidance']='The incomplete backup directory was removed when possible. Check installation status before retrying; the workbench may remain stopped.'
        elif args.command in {'verify-backup','restore'} and str(exc)=='legacy_backup_origin_required':
            result['code']='legacy_backup_origin_required'
            result['guidance']='Use --legacy-manifest-sha256 with a trusted digest retained independently when this v1 backup was created.'
        elif args.command in {'verify-backup','restore'} and str(exc) in {
                'invalid_backup_authentication','backup_digest_mismatch','matching_source_backup_required',
                'original_keys_required','backup_time_in_future','fresh_restore_target_required'}:
            result['code']=str(exc)
            result['guidance']='Check the trusted backup, original keys, clock and matching installation. Restore only to a fresh project.'
        elif args.command=='restore':
            result['guidance']='The backup files are unchanged. Cleanup of resources created during this restore was attempted. Check that the target is fresh before retrying.'
        return denied(result)


if __name__=='__main__': raise SystemExit(main())
