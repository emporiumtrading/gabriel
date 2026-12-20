"""Exercise the actual host controller, fresh Docker services and HTTPS UI privately."""
import http.client
import io
import json
import os
import platform
from pathlib import Path
import re
import secrets
import ssl
import sys
import tarfile
from urllib.parse import urlencode

repo=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(repo/'tooling/scripts'))
from gabriel_install import DockerOperationError,Installation,prepare,checked_stream,digest,run


def browser_ca(root):
    receipt=root/'web-tls.json'
    if receipt.exists():
        value=json.loads(receipt.read_text())
        return root/value['directory']/'ca.pem'
    return root/'tls/ca.pem'


def request(root,port,path,fields=None,cookie=None,cafile=None):
    client=http.client.HTTPSConnection('localhost',port,context=ssl.create_default_context(cafile=str(cafile or browser_ca(root))),timeout=10)
    headers={'Origin':'https://localhost:'+str(port)}
    if fields is not None: headers['Content-Type']='application/x-www-form-urlencoded'
    if cookie: headers['Cookie']=cookie
    try:
        client.request('POST' if fields is not None else 'GET',path,body=urlencode(fields) if fields is not None else None,headers=headers)
        response=client.getresponse()
        return response.status,response.read().decode(),dict(response.getheaders())
    finally: client.close()


def connect(root,app,password):
    port=app.config['port']
    for attempt in range(2):
        result=app.open(password)
        code,html,_=request(root,port,'/claim')
        if code==200: break
        # A stalled runner can spend the process's full claim window before reaching the loopback endpoint.
        expired=code==403 and '<h1>Access ticket expired</h1>' in html
        if not expired or attempt:
            raise AssertionError(f'workbench claim page unavailable: HTTP {code}; expiry page={expired}')
        print('Generated acceptance runner missed the claim window; opening one new authenticated session.',flush=True)
    csrf=re.search(r'name="csrf" value="([A-Za-z0-9_-]+)"',html)[1]
    assert request(root,port,'/claim',dict(csrf='wrong',ticket=result['ticket']))[0]==403
    code,_,headers=request(root,port,'/claim',dict(csrf=csrf,ticket=result['ticket']));assert code==303
    cookie=headers['Set-Cookie'].split(';',1)[0]
    assert all(part in headers['Set-Cookie'] for part in ('Secure','HttpOnly','SameSite=Strict'))
    assert request(root,port,'/cases')[0]==403
    return cookie,csrf


def verify_database_tls(app):
    program="""import os,socket
import psycopg
from gabriel.identity.cli import read_secret
dsn=read_secret(os.environ['GABRIEL_IDENTITY_DSN_FILE'])
with psycopg.connect(dsn,connect_timeout=4) as c:
    assert c.execute('SELECT ssl FROM pg_stat_ssl WHERE pid=pg_backend_pid()').fetchone()==(True,)
def denied(overrides,message):
    try:
        with psycopg.connect(dsn,connect_timeout=4,**overrides):
            raise AssertionError('unsafe database transport admitted')
    except psycopg.OperationalError as exc:
        assert message in str(exc), 'expected database transport denial missing'
denied({'sslmode':'disable'},'no encryption')
denied({'host':'incorrect-gabriel-service','hostaddr':socket.gethostbyname('identity-db')},'does not match host name')
print('PASS')
"""
    output=app.compose('run','--rm','--no-deps','-T','--entrypoint','python','operator','-c',program)
    assert output.strip()==b'PASS'


def restore_denied(app, backup, keys, expected):
    try:
        app.restore(backup,keys)
    except ValueError as exc:
        assert str(exc)==expected
    else:
        raise AssertionError('unsafe restore accepted: '+expected)


def rehearsal_large_archive(directory,image):
    """Use the actual non-root image with a disposable target, no keys or tenant volumes."""
    source=directory/'synthetic.tar.gz'
    with tarfile.open(source,'w:gz',compresslevel=1) as archive:
        for index in range(4097):
            member=tarfile.TarInfo(f'./{index:032x}.gbe')
            member.size=32768
            archive.addfile(member,io.BytesIO(index.to_bytes(4,'big')*8192))
    program="""from pathlib import Path
import json,sys
from gabriel.identity.installation import restore_objects
result=restore_objects(sys.stdin.buffer)
target=Path('/restore')
assert result=={'restored_objects':4097} and len(list(target.iterdir()))==4097
for index in range(4097):
    item=target/f'{index:032x}.gbe'
    assert item.read_bytes()==index.to_bytes(4,'big')*8192 and item.stat().st_mode & 0o077 == 0
print(json.dumps(result))
"""
    with checked_stream(source,digest(source)) as checked:
        raw=run(['docker','run','--rm','-i','--network','none','--read-only','--cap-drop','ALL',
                 '--security-opt','no-new-privileges','--tmpfs','/restore:rw,noexec,nosuid,nodev,size=192m,uid=10001,gid=10001,mode=0700',
                 '-e','GABRIEL_EVIDENCE_ROOT=/restore','--entrypoint','python',image,'-c',program],payload=checked,timeout=120)
    assert json.loads(raw)==dict(restored_objects=4097)
    print('PASS: verified 4097 synthetic files and 134250496 expanded bytes in a fresh isolated volume',flush=True)
    return dict(generated_files=4097,expanded_bytes=4097*32768,checked_bytes_and_permissions=True)


def main():
    directory=Path(sys.argv[1]);directory.mkdir(mode=0o700)
    image=sys.argv[2]
    secret=secrets.token_urlsafe(32)
    apps=[]
    try:
        large=rehearsal_large_archive(directory,image)
        root=directory/'original'
        prepare(root,18444,image)
        app=Installation(root);apps.append(app)
        assert app.config['schema_version']==2 and app.config['operator_supplied_image'] is True
        assert app.config['source_commit'] is None and app.config['source_tree_sha1'] is None
        assert len(app.config['image_config_sha256'])==64 and app.config['provenance_override'] is None
        readiness=json.loads(app.compose('run','--rm','--no-deps','-T','--entrypoint','python','operator',
            '-m','gabriel.identity.gateway_cli','ai-readiness','--ai-model','openai/gpt-oss-120b'))
        assert readiness['projection_version']=='browser-candidate-ai-v1'
        assert not readiness['production_admitted'] and not readiness['raw_page_text_export']
        assert not readiness['reviewed_memory_export'] and not readiness['external_actions_enabled']
        assert re.fullmatch('[a-f0-9]{64}',readiness['configuration_digest'])
        (directory/'browser-ai-readiness.json').write_text(json.dumps(readiness,indent=2))
        config=json.loads(app.compose('--profile','operator','config','--format','json'))
        assert config['networks']['private']['internal']
        assert set(config['services']['workbench']['networks'])=={'private','toolbus'}
        toolbox=config['services']['investigation-tools']
        assert config['networks']['toolbus']['internal'] and set(toolbox['networks'])=={'toolbus'}
        assert {s['source'] for s in toolbox['secrets']}=={'toolbus_ca','toolbus_tools_certificate','toolbus_tools_key','toolbus_tools_token'}
        assert not toolbox.get('volumes') and not toolbox.get('ports')
        assert set(toolbox['environment'])=={'GABRIEL_TOOLBUS_CA_FILE','GABRIEL_TOOLBUS_CERT_FILE','GABRIEL_TOOLBUS_KEY_FILE','GABRIEL_TOOLBUS_TOKEN_FILE'}
        assert toolbox['read_only'] and toolbox['cap_drop']==['ALL'] and toolbox['user']=='10001:10001'
        hermes=config['services']['hermes']
        assert set(hermes['networks'])=={'toolbus'} and not hermes.get('volumes') and not hermes.get('ports')
        assert {s['source'] for s in hermes['secrets']}=={'toolbus_ca','toolbus_hermes_certificate','toolbus_hermes_key','toolbus_hermes_token'}
        assert hermes['read_only'] and hermes['cap_drop']==['ALL'] and hermes['user']=='10001:10001'
        assert 'hermes' in config['services']['workbench']['depends_on']
        database=config['services']['identity-db']
        assert database['read_only'] and database['cap_drop']==['ALL'] and database['user']=='70:70'
        assert 'no-new-privileges:true' in database['security_opt']
        assert set(database['tmpfs'])=={
            '/run/postgresql:rw,noexec,nosuid,nodev,size=8m,mode=1770,uid=70,gid=70',
            '/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777',
            '/run/gabriel-db-tls:rw,noexec,nosuid,nodev,size=1m,mode=700,uid=70,gid=70'}
        assert not database.get('ports')
        assert not config['services']['workbench'].get('ports')
        assert config['services']['local-entry']['ports'][0]['host_ip']=='127.0.0.1'
        assert not config['services']['local-entry'].get('secrets') and not config['services']['local-entry'].get('volumes')
        assert config['services']['workbench']['read_only'] and config['services']['workbench']['user']=='10001:10001'
        assert config['services']['workbench']['tmpfs']==['/tmp:rw,noexec,nosuid,nodev,size=64m']
        assert 'owner_dsn' not in {s['source'] for s in config['services']['workbench']['secrets']}
        for name in ('identity-db','operator','workbench'):
            assert config['services'][name]['environment']['PGSSLMODE']=='verify-full'
            secrets_for_service={s['source'] for s in config['services'][name]['secrets']}
            assert 'db_tls_ca' in secrets_for_service
            assert ('db_tls_key' in secrets_for_service)==(name=='identity-db')
            assert ('db_tls_certificate' in secrets_for_service)==(name=='identity-db')
        app.start_db()
        (directory/'installation-network.json').write_text(json.dumps(app.check_network(),indent=2))
        identity=app.operator('initialize',dict(organization='Generated installation lab',username='owner',password=secret))
        verify_database_tls(app)
        assert set(identity)=={'organization_id','user_id','username'}
        try: app.operator('initialize',dict(organization='Duplicate fixture',username='owner',password=secret))
        except ValueError: pass
        else: raise AssertionError('duplicate initialization admitted')
        cookie,csrf=connect(root,app,secret)
        assert request(root,18444,'/providers',cookie=cookie)[0]==200
        tooling=json.loads(app.compose('exec','-T','workbench','python','-c',"import json; from gabriel.identity.investigation_tools import remote; print(json.dumps(remote('inspect_toolkit')))"))
        assert tooling['status']=='ready' and tooling['packaged_tools_ready']
        supervisor=json.loads(app.compose('exec','-T','workbench','python','-c',"import json; from gabriel.identity.hermes_bridge import health; print(json.dumps(health()))"))
        assert supervisor['status']=='ready' and supervisor['upstream']=='bf0203a794a07aac3ff764972ab9087baa4e4f4e'
        (directory/'hermes-runtime-readiness.json').write_text(json.dumps(supervisor,indent=2))
        analyst_password=secrets.token_urlsafe(24)
        assert request(root,18444,'/members/create',dict(csrf=csrf,username='generated-install-analyst',password=analyst_password,role='analyst'),cookie)[0]==303
        opened=app.open(analyst_password,username='generated-install-analyst')
        code,html,_=request(root,18444,'/claim');assert code==200
        form_csrf=re.search(r'name="csrf" value="([A-Za-z0-9_-]+)"',html)[1]
        code,_,headers=request(root,18444,'/claim',dict(csrf=form_csrf,ticket=opened['ticket']));assert code==303
        analyst_cookie=headers['Set-Cookie'].split(';',1)[0]
        assert request(root,18444,'/personal-providers',cookie=analyst_cookie)[0]==200
        assert request(root,18444,'/providers',cookie=analyst_cookie)[0]==403
        cookie,csrf=connect(root,app,secret)
        optional=Installation(root)
        optional.command.extend(['--file',str(repo/'compose.gabriel-specialist-ai.yml')])
        ai_config=json.loads(optional.compose('--profile','operator','config','--format','json'))
        assert set(ai_config['services']['workbench']['networks'])=={'private','toolbus','ai_proxy'}
        assert ai_config['services']['workbench']['environment'].get('GABRIEL_AI_EGRESS_PROXY')=='ai-egress-proxy:8085'
        assert set(ai_config['services']['ai-egress-proxy']['networks'])=={'ai_proxy','ai_egress'}
        assert ai_config['networks']['ai_proxy']['internal'] is True
        assert not ai_config['networks']['ai_egress'].get('internal')
        assert set(ai_config['services']['investigation-tools']['networks'])=={'toolbus'}
        assert set(ai_config['services']['identity-db']['networks'])=={'private'}

        ai_open=app.open(secret,ai_egress=True)
        code,html,_=request(root,18444,'/claim');assert code==200
        form_csrf=re.search(r'name="csrf" value="([A-Za-z0-9_-]+)"',html)[1]
        code,_,headers=request(root,18444,'/claim',dict(csrf=form_csrf,ticket=ai_open['ticket']));assert code==303
        ai_cookie=headers['Set-Cookie'].split(';',1)[0]
        assert request(root,18444,'/cases',cookie=ai_cookie)[0]==200
        egress_probe="""import http.client,os,socket
assert os.environ.get('GABRIEL_AI_EGRESS_PROXY')=='ai-egress-proxy:8085'
try:
    socket.create_connection(('openrouter.ai',443),timeout=2)
except OSError:
    pass
else:
    raise AssertionError('direct provider egress admitted')
client=http.client.HTTPConnection('ai-egress-proxy',8085,timeout=3)
client.request('GET','/health')
response=client.getresponse();response.read()
assert response.status==200
client.close()
client=http.client.HTTPConnection('ai-egress-proxy',8085,timeout=3)
client.set_tunnel('example.com',443)
try:
    client.connect()
except OSError as exc:
    assert '403' in str(exc)
else:
    raise AssertionError('unreviewed CONNECT target admitted')
print('PASS')
"""
        output=app.compose('exec','-T','workbench','python','-c',egress_probe)
        assert output.strip()==b'PASS'
        cookie,csrf=connect(root,app,secret)
        proxy_name=app.config['project']+'-ai-egress-proxy-1'
        assert run(['docker','inspect','--format','{{.State.Running}}',proxy_name]).strip()==b'false'
        (directory/'ai-egress-proxy.json').write_text(json.dumps(dict(
            fixed_proxy_environment=True,workbench_https_live=True,proxy_health=True,
            direct_provider_connection_denied=True,unreviewed_connect_denied=True,
            ordinary_open_proxy_stopped=True,
            provider_networks={'workbench':['private','toolbus','ai_proxy'],'proxy':['ai_proxy','ai_egress']}),indent=2)+'\n')

        code,html,_=request(root,18444,'/cases/new',cookie=cookie);assert code==200
        nonce=re.search(r'name="nonce" value="([A-Za-z0-9_-]+)"',html)[1]
        code,_,headers=request(root,18444,'/cases',dict(csrf=csrf,nonce=nonce,title='Generated persistent installation case'),cookie)
        assert code==303
        location=headers['Location']
        assert request(root,18444,location,cookie=cookie)[0]==200
        # The live application writes encrypted evidence before backup, then verifies it after restore.
        evidence_script="""import json,os
from uuid import uuid4
from gabriel.identity.installation import active,service
from gabriel.identity.checkpoints import read_document
from gabriel.identity.retention import RetentionService
app=service();token=read_document(active()/'human.json',private=True)['token']
case=app.list_cases(token)[0]['id']
row=app.acquire(token,case,uuid4(),'Generated installation recovery evidence.','generated installation fixture',approved=True)
retention=RetentionService(app._dsn,app.store)
retention.set_retention(token,90)
retention.set_retention(token,30)
hold=retention.place_hold(token,case,'Generated recovery hold')
from gabriel.identity.machine import ServiceIdentityService
machine=ServiceIdentityService(app._dsn)
task=machine.create_task(token,'Recovery check',['evidence.hash'])
machine.issue_service(token,'Recovery check worker',task['id'],['evidence.hash'])
app.begin_coordinator(token,case,uuid4())
memory=app.propose_memory(token,case,row['id'],uuid4(),'fact','case','generated.recovery')
app.review_memory(token,memory['id'],'approved',row['digest'],acknowledged=True)
assert len(app.retrieve_memory(token,case))==1
chain=[event['event_hash'] for event in app.custody(token,row['id'])]
print(json.dumps({'case':str(case),'evidence':str(row['id']),'hold':str(hold['id']),'chain':chain}))
"""
        raw=app.compose('run','--rm','--no-deps','-T','--entrypoint','python','operator','-c',evidence_script)
        evidence=json.loads(raw)
        app.compose('restart','identity-db');app.start_db()
        assert request(root,18444,location,cookie=cookie)[0]==200
        old_cookie=cookie
        cookie,csrf=connect(root,app,secret)
        assert request(root,18444,'/cases',cookie=old_cookie)[0]==403
        assert 'Generated persistent installation case' in request(root,18444,'/cases',cookie=cookie)[1]
        original_ca=Path(app.env['GABRIEL_DB_TLS_DIR'])/'ca.pem'
        original_browser_ca=(root/'tls'/'ca.pem').read_bytes()
        assert app.renew_database_tls()['requires_fresh_login']
        before=app.env['GABRIEL_TOOLBUS_TLS_DIR']
        renewed=app.renew_toolbus_tls()
        assert renewed=={'toolbus_tls_renewed':True,'services_stopped':True,'requires_fresh_login':True}
        assert app.env['GABRIEL_TOOLBUS_TLS_DIR']!=before
        assert not app.compose('ps','--status','running','--quiet','hermes','investigation-tools','workbench','local-entry').strip()
        app=Installation(root);apps[0]=app
        assert (Path(app.env['GABRIEL_DB_TLS_DIR'])/'ca.pem').read_bytes()!=original_ca.read_bytes()
        assert (root/'tls'/'ca.pem').read_bytes()==original_browser_ca
        assert app.renew_web_tls()=={'web_tls_renewed':True,'services_stopped':True,'requires_fresh_login':True,'browser_trust_update_required':True}
        app=Installation(root);apps[0]=app
        assert app.web_tls_generation is not None
        assert (Path(app.env['GABRIEL_WEB_TLS_DIR'])/'ca.pem').read_bytes()!=original_browser_ca
        cookie,csrf=connect(root,app,secret)
        try:
            request(root,18444,'/cases',cafile=root/'tls/ca.pem')
        except ssl.SSLError:
            pass
        else:
            raise AssertionError('retired browser TLS authority still trusted')
        assert 'Generated persistent installation case' in request(root,18444,'/cases',cookie=cookie)[1]
        verify_database_tls(app)
        backup=directory/'backup';app.backup(backup)
        inventory=app.assess_backup(backup)
        coverage=inventory['coverage']
        assert coverage['floor_days']==90 and coverage['held_objects']==1
        assert coverage['backup_days']==7 and coverage['backup_review_due'] is False
        assert coverage['inside_retention_floor']==1 and coverage['unknown_or_unready']==0
        assert not coverage['disposal_authorized'] and not inventory['deletion_performed']
        assert evidence['case'] not in json.dumps(inventory) and evidence['evidence'] not in json.dumps(inventory)
        assert set(p.name for p in backup.iterdir())=={'database.dump','evidence.tar.gz','backup.json'}
        backup_manifest=json.loads((backup/'backup.json').read_text())
        assert backup_manifest['schema_version']==3 and backup_manifest['operator_supplied_image'] is True
        assert backup_manifest['source_commit'] is None and backup_manifest['source_tree_sha1'] is None
        assert backup_manifest['image_config_sha256']==app.config['image_config_sha256']
        target=directory/'restored';prepare(target,18445,image)
        restored=Installation(target);apps.append(restored)
        restore_denied(restored,backup,target,'original_keys_required')
        check=restored.verify_backup(backup,root)
        assert check['backup_verified'] and not check['restore_performed']
        assert check['measurement']['authentication']=='evidence_key_hmac_v2'
        assert check['measurement']['snapshot_age_seconds']>=0
        descriptor=backup/'backup.json'
        trusted=descriptor.read_bytes()
        try:
            changed=json.loads(trusted)
            changed['snapshot_at']='2000-01-01T00:00:00+00:00'
            descriptor.write_text(json.dumps(changed))
            restore_denied(restored,backup,root,'invalid_backup_authentication')
            changed.pop('snapshot_at')
            changed.pop('manifest_hmac_sha256')
            changed.update(schema_version=1,purpose='gabriel-quiesced-test-backup-v1')
            descriptor.write_text(json.dumps(changed))
            restore_denied(restored,backup,root,'matching_source_backup_required')
        finally:
            descriptor.write_bytes(trusted)
        # Alter generated data without changing the manifest, then restore the fixture byte.
        with (backup/'database.dump').open('r+b') as stream:
            stream.seek(-1,os.SEEK_END);offset=stream.tell();original=stream.read(1)
            stream.seek(offset);stream.write(bytes([original[0]^1]));stream.flush()
            try:
                restore_denied(restored,backup,root,'backup_digest_mismatch')
            finally:
                stream.seek(offset);stream.write(original)
        assert not restored.compose('ps','--all','--quiet').strip()
        receipt=restored.restore(backup,root)
        measurement=receipt.pop('recovery_measurement')
        assert receipt=={'restored':True,'requires_fresh_login':True,'production_admitted':False}
        assert measurement['scope']=='successful_local_fresh_restore' and measurement['elapsed_seconds']>=0
        assert measurement['database_dump_bytes']==(backup/'database.dump').stat().st_size
        assert measurement['evidence_archive_bytes']==(backup/'evidence.tar.gz').stat().st_size
        assert measurement['evidence_objects']>0 and measurement['expanded_evidence_bytes']>0
        restore_denied(restored,backup,root,'fresh_restore_target_required')
        verify_database_tls(restored)
        boundary="""from gabriel.identity.installation import service,connection
with connection(service()._dsn) as conn:
    assert not conn.execute('SELECT 1 FROM gabriel_identity.sessions WHERE revoked_at IS NULL').fetchone()
    assert not conn.execute('SELECT 1 FROM gabriel_identity.service_grants WHERE revoked_at IS NULL').fetchone()
    assert conn.execute('SELECT 1 FROM gabriel_identity.service_grants WHERE revoked_at IS NOT NULL').fetchone()
    assert not conn.execute("SELECT 1 FROM gabriel_identity.investigation_tasks WHERE state='active'").fetchone()
    assert conn.execute("SELECT 1 FROM gabriel_identity.audit_events WHERE event='recovery.authority_reset' AND actor_id IS NULL").fetchone()
"""
        restored.compose('run','--rm','--no-deps','-T','--entrypoint','python','operator','-c',boundary)
        original_cookie=cookie
        cookie,csrf=connect(target,restored,secret)
        assert request(target,18445,location,cookie=original_cookie)[0]==403
        assert 'Generated persistent installation case' in request(target,18445,'/cases',cookie=cookie)[1]
        code,html,_=request(target,18445,location+'/governance',cookie=cookie)
        assert code==200 and 'Active holds: 1' in html and evidence['hold'] in html
        assert 'Configured: 30 days' in html and 'Historical floor: 90 days' in html
        verify="""import json,sys
from gabriel.identity.installation import active,service
from gabriel.identity.checkpoints import read_document
from gabriel.identity.retention import RetentionService
from gabriel.identity.service import AccessDenied
expected=json.loads(sys.argv[1])
app=service();token=read_document(active()/'human.json',private=True)['token']
assert app.retrieve_memory(token,expected['case'])==[]
assert app.list_memory(token,expected['case'])['records'][0]['status']=='reset'
assert app.list_coordinator_runs(token,expected['case'])['runs'][0]['status']=='stopped'
chain=[event['event_hash'] for event in app.custody(token,expected['evidence'])]
assert chain==expected['chain']
verified=app.verify_case(token,expected['case'])
assert verified['complete'] and [item['evidence_id'] for item in verified['evidence']]==[expected['evidence']]
assert app.read_evidence(token,expected['evidence']).reveal()==b'Generated installation recovery evidence.'
retention=RetentionService(app._dsn,app.store)
governance=retention.governance(token,expected['case'])
assert len(governance['holds'])==1
hold=governance['holds'][0]
assert str(hold['id'])==expected['hold'] and hold['state']=='active'
assert hold['coverage']==[{'evidence_id':expected['evidence'],'content':'verified_present','disposition':None}]
try:
    retention.release_hold(token,hold['id'],hold['digest'],'Generated attempted self-release')
except AccessDenied as exc:
    assert str(exc)=='hold_release_not_permitted'
else:
    raise AssertionError('restored hold lost independent release requirement')
print('PASS')
"""
        output=restored.compose('run','--rm','--no-deps','-T','--entrypoint','python','operator','-c',verify,json.dumps(evidence))
        assert output.strip()==b'PASS'
        assert restored.operator('receipt')==identity
        restored.stop();restored.start_db()
        cookie,_=connect(target,restored,secret)
        assert request(target,18445,'/cases',cookie=cookie)[0]==200
        (directory/'restore-verification.json').write_text(json.dumps(dict(
            scope='generated Docker recovery fixtures',
            controller_os=platform.system(),controller_arch=platform.machine(),image=image,
            distinct_project=True,original_keys_required=True,modified_backup_denied=True,
            authenticated_manifest=True,unauthenticated_downgrade_denied=True,backup_preflight=True,
            generated_archive_rehearsal=large,
            prior_authority_retired=True,restored_memory_requires_new_review=True,
            existing_target_denied=True,prior_cookie_denied=True,custody_chain_preserved=True,
            active_hold_and_coverage_preserved=True,creator_hold_release_denied=True,historical_retention_floor_preserved=True,
            native_operator_acceptance=False),indent=2)+'\n')
        print('PASS: browser AI module/readiness in rebuilt image; fresh installation; least-privilege loopback HTTPS; hashed owner identity; case and encrypted evidence persistence; old-cookie denial; quiesced backup; fresh-project restore with original keys; fresh login after Stop')
    except DockerOperationError as exc:
        diagnostic=((exc.stdout or b'')+b'\n'+(exc.stderr or b'')).decode(errors='replace')
        replacements=[secret]
        for app in apps:
            for folder in ('database','provider','evidence'):
                for file in (app.root/folder).iterdir():
                    text=file.read_text().strip();replacements.append(text)
                    try:
                        value=json.loads(text)
                        replacements.extend(value.get('keys',{}).values())
                    except ValueError: pass
        for value in sorted(replacements,key=len,reverse=True):
            if value: diagnostic=diagnostic.replace(value,'[GENERATED SECRET REMOVED]')
        diagnostic=re.sub(r'(?:gwt1_|gb1_|gwu1_)[A-Za-z0-9_-]+','[GENERATED TOKEN REMOVED]',diagnostic)
        print('GENERATED-LAB DIAGNOSTIC ONLY: '+diagnostic[-6000:],flush=True)
        raise
    finally:
        for app in apps:
            app.compose('--profile','operator','down','--volumes','--remove-orphans')


if __name__=='__main__': main()
