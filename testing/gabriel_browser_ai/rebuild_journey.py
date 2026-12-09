"""Generated-data Docker upgrade rehearsal; never operates on an existing user installation."""
from pathlib import Path
import json
import os
import secrets
import sys

repo=Path(__file__).resolve().parents[2]
sys.path.insert(0,str(repo))
from testing.gabriel_identity.installation_journey import connect,request,verify_database_tls
from tooling.scripts.gabriel_install import DB_TLS_RECEIPT,Installation,InstallationDatabaseTlsRequired,prepare,digest


def main():
    root=Path(sys.argv[1]);root.mkdir(mode=0o700)
    image=sys.argv[2];password=secrets.token_urlsafe(32);app=None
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
        historical="""import os
from gabriel.identity.cli import read_secret
from gabriel.identity.service import connection
with connection(read_secret(os.environ['GABRIEL_MIGRATION_DSN_FILE']),runtime=False) as c:
 assert c.execute('SELECT max(version) AS n FROM gabriel_identity.migrations').fetchone()['n']==42
 c.execute('DROP TABLE gabriel_identity.finding_escalation_decisions,gabriel_identity.finding_escalation_assignments,gabriel_identity.finding_escalations')
 c.execute('DELETE FROM gabriel_identity.migrations WHERE version IN (40,41,42)')
 c.execute('DROP TABLE gabriel_identity.case_associations')
 c.execute('DELETE FROM gabriel_identity.migrations WHERE version IN (38,39)')
 c.execute('DROP TABLE gabriel_identity.action_review_assignments')
 c.execute('DELETE FROM gabriel_identity.migrations WHERE version=37')
 c.execute('DROP TABLE gabriel_identity.case_triage')
 c.execute('DELETE FROM gabriel_identity.migrations WHERE version=36')
 c.execute('ALTER TABLE gabriel_identity.hermes_runs DROP CONSTRAINT hermes_report_answer')
 c.execute('ALTER TABLE gabriel_identity.hermes_runs DROP COLUMN analyst_question,DROP COLUMN state,DROP COLUMN activity,DROP COLUMN report_answer_evidence_id,DROP COLUMN updated_at')
 c.execute('DELETE FROM gabriel_identity.migrations WHERE version=35')
 c.execute('DROP TABLE gabriel_identity.mcp_connection_secrets,gabriel_identity.mcp_connections')
 c.execute('DELETE FROM gabriel_identity.migrations WHERE version=34')
 c.execute('ALTER TABLE gabriel_identity.hermes_runs DROP COLUMN provider,DROP COLUMN specialist_provider')
 c.execute('ALTER TABLE gabriel_identity.specialist_agent_jobs DROP COLUMN provider')
 c.execute('DELETE FROM gabriel_identity.migrations WHERE version=33')
 c.execute('DELETE FROM gabriel_identity.migrations WHERE version=32')
 assert c.execute('SELECT max(version) AS n FROM gabriel_identity.migrations').fetchone()['n']==31
 c.execute('DROP TRIGGER require_memory_case_purpose ON gabriel_identity.memory_records')
 c.execute('DROP FUNCTION gabriel_identity.require_memory_case_purpose()')
 c.execute('DROP TRIGGER require_case_purpose ON gabriel_identity.cases')
 c.execute('DROP FUNCTION gabriel_identity.require_case_purpose()')
 c.execute('ALTER TABLE gabriel_identity.cases DROP COLUMN purpose')
 c.execute('DELETE FROM gabriel_identity.migrations WHERE version=31')
 c.execute('ALTER TABLE gabriel_identity.specialist_agent_jobs DROP COLUMN supervisor_run_id')
 c.execute('DROP TABLE gabriel_identity.hermes_runs')
 c.execute('DELETE FROM gabriel_identity.migrations WHERE version=30')
 c.execute('DROP TABLE gabriel_identity.specialist_agent_stops,gabriel_identity.specialist_agent_jobs,gabriel_identity.personal_provider_secrets')
 c.execute('ALTER TABLE gabriel_identity.model_price_quotes DROP COLUMN purpose')
 c.execute('ALTER TABLE gabriel_identity.coordinator_runs DROP CONSTRAINT coordinator_plan_bounds')
 c.execute("ALTER TABLE gabriel_identity.coordinator_runs ADD CONSTRAINT coordinator_plan_bounds CHECK ((plan_version='local-coordinator-v1' AND input_evidence_id IS NULL AND max_steps BETWEEN 1 AND 2) OR (plan_version='local-specialist-coordinator-v2' AND input_evidence_id IS NOT NULL AND max_steps=12) OR (plan_version='browser-ai-coordinator-v1' AND input_evidence_id IS NOT NULL AND max_steps=1))")
 c.execute('DELETE FROM gabriel_identity.migrations WHERE version=29')
 assert c.execute('SELECT max(version) AS n FROM gabriel_identity.migrations').fetchone()['n']==28
"""
        app.compose('run','--rm','--no-deps','-T','--entrypoint','python','operator','-c',historical)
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
 assert c.execute('SELECT max(version) AS n FROM gabriel_identity.migrations').fetchone()['n']==42
print('PASS')
"""
        assert app.compose('run','--rm','--no-deps','-T','--entrypoint','python','operator','-c',verify,evidence['evidence']).strip()==b'PASS'
        assert app.operator('receipt')==owner
        report=dict(status='PASS',schema_from=28,schema_to=42,image=image,owner_retained=True,
            original_keys_retained=True,encrypted_evidence_retained=True,old_cookie_denied=True,
            browser_ai=rebuilt['browser_ai'],environment='generated Docker schema-upgrade rehearsal; native Mac execution not established')
        (root/'rebuild-result.json').write_text(json.dumps(report,indent=2))
        print('PASS: existing project rebuilt; schema 28 to 42; owner, keys and encrypted evidence retained; old cookie denied')
    finally:
        if app:
            try:app.compose('down','--volumes','--remove-orphans')
            except Exception:pass


if __name__=='__main__':main()
