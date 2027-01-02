"""Generated-data Docker upgrade rehearsal; never operates on an existing user installation."""
from pathlib import Path
import json
import os
import platform
import secrets
import sys

repo=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(repo))


def latest_schema():
    versions=[1]
    for path in (repo/'gabriel/identity').glob('schema_v*.sql'):
        suffix=path.stem.removeprefix('schema_v')
        if suffix.isdigit():
            versions.append(int(suffix))
    return max(versions)

from testing.gabriel_identity.installation_journey import connect,request,verify_database_tls
from tooling.scripts.gabriel_install import DB_TLS_RECEIPT,Installation,InstallationDatabaseTlsRequired,prepare,digest


def main():
    root=Path(sys.argv[1]);root.mkdir(mode=0o700)
    image=sys.argv[2];password=secrets.token_urlsafe(32);app=None
    schema_to=latest_schema()
    try:
        directory=root/'existing'
        prepare(directory,18446,image)
        app=Installation(directory);app.start_db()
        owner=app.operator('initialize',dict(organization='Generated rebuild lab',username='owner',password=password))
        cookie,_=connect(directory,app,password)
        program="""import json
from uuid import uuid4
from gabriel.identity.installation import active,service
from gabriel.identity.checkpoints import read_document
s=service();token=read_document(active()/'human.json',private=True)['token']
case=s.create_case(token,'Generated retained rebuild case')
value=s.acquire(token,case['id'],uuid4(),'Generated retained encrypted rebuild evidence','Generated rebuild fixture',approved=True)
print(json.dumps({'case':str(case['id']),'evidence':str(value['id'])}))
"""
        evidence=json.loads(app.compose('run','--rm','--no-deps','-T','--entrypoint','python','operator','-c',program))
        keys={name:digest(directory/name/'keyring.json') for name in ('provider','evidence')}
        # Use the same ordered rollback as the disposable migration fixtures.
        historical="""import os,runpy
from gabriel.identity.cli import read_secret
from gabriel.identity.service import connection
with connection(read_secret(os.environ['GABRIEL_MIGRATION_DSN_FILE']),runtime=False) as c:
 assert c.execute('SELECT max(version) AS n FROM gabriel_identity.migrations').fetchone()['n']=="""+str(schema_to)+"""
 runpy.run_path('/db_history.py')['remove_v29'](c)
 assert c.execute('SELECT max(version) AS n FROM gabriel_identity.migrations').fetchone()['n']==28
"""
        history=repo/'testing/gabriel_identity/db_history.py'
        app.compose('run','--rm','--no-deps','-T','-v',str(history)+':/db_history.py:ro',
            '--entrypoint','python','operator','-c',historical)
        # Rehearse upgrade from the older installer using its original Compose profile.
        app.compose('stop','local-entry','workbench','identity-db')
        (directory/DB_TLS_RECEIPT).unlink()
        app=Installation(directory)
        try: app.start_db()
        except InstallationDatabaseTlsRequired: pass
        else: raise AssertionError('old installation restarted without verified database TLS')
        rebuilt=app.rebuild(root/'before-rebuild',image)
        assert rebuilt['rebuilt'] and rebuilt['original_identity_retained'] and rebuilt['original_keys_retained']
        assert not rebuilt['browser_ai']['production_admitted']
        app=Installation(directory)
        verify_database_tls(app)
        assert {name:digest(directory/name/'keyring.json') for name in keys}==keys
        fresh,_=connect(directory,app,password)
        assert request(directory,18446,'/cases',cookie=cookie)[0]==403
        assert 'Generated retained rebuild case' in request(directory,18446,'/cases',cookie=fresh)[1]
        verify="""import json,os,sys
from gabriel.identity.installation import active,service
from gabriel.identity.checkpoints import read_document
from gabriel.identity.cli import read_secret
from gabriel.identity.service import connection
s=service();token=read_document(active()/'human.json',private=True)['token']
assert s.read_evidence(token,sys.argv[1]).reveal()==b'Generated retained encrypted rebuild evidence'
with connection(read_secret(os.environ['GABRIEL_MIGRATION_DSN_FILE']),runtime=False) as c:
 assert c.execute('SELECT max(version) AS n FROM gabriel_identity.migrations').fetchone()['n']=="""+str(schema_to)+"""
print('PASS')
"""
        assert app.compose('run','--rm','--no-deps','-T','--entrypoint','python','operator','-c',verify,evidence['evidence']).strip()==b'PASS'
        assert app.operator('receipt')==owner
        report=dict(status='PASS',schema_from=28,schema_to=schema_to,image=image,owner_retained=True,
            original_keys_retained=True,encrypted_evidence_retained=True,old_cookie_denied=True,
            browser_ai=rebuilt['browser_ai'],environment='generated Docker schema-upgrade rehearsal',
            controller_os=platform.system(),controller_arch=platform.machine(),native_operator_acceptance=False)
        (root/'rebuild-result.json').write_text(json.dumps(report,indent=2))
        print(f"PASS: existing project rebuilt; schema {report['schema_from']} to {report['schema_to']}; "
              "owner, keys and encrypted evidence retained; old cookie denied")
    finally:
        if app:
            try:app.compose('down','--volumes','--remove-orphans')
            except Exception:pass


if __name__=='__main__':main()
