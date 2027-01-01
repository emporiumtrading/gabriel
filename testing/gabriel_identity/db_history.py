"""Prepare historical states only inside the generated disposable test database."""


def remove_v4(conn):
    remove_v5(conn)
    conn.execute('DROP TABLE gabriel_identity.task_executions')
    conn.execute('ALTER TABLE gabriel_identity.service_grants DROP COLUMN bound_task_id')
    conn.execute('DROP TABLE gabriel_identity.investigation_tasks')
    conn.execute('ALTER TABLE gabriel_identity.service_grants DROP CONSTRAINT service_grants_audience_check')
    # Reconstruct the actual v3 protocol. Tokens remain test fixtures, never used as live credentials.
    conn.execute("UPDATE gabriel_identity.service_grants SET audience='gabriel-local-worker-v1'")
    conn.execute("ALTER TABLE gabriel_identity.service_grants ADD CONSTRAINT service_grants_audience_check CHECK (audience='gabriel-local-worker-v1')")
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=4')


def remove_v5(conn):
    remove_v6(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.cases') AS t").fetchone()['t'] is not None:
        conn.execute('''DROP TABLE gabriel_identity.evidence_exports,gabriel_identity.custody_events,
            gabriel_identity.evidence_objects,gabriel_identity.case_tasks,gabriel_identity.cases,
            gabriel_identity.evidence_key_registry''')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=5')


def remove_v6(conn):
    remove_v7(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.action_requests') AS t").fetchone()['t'] is not None:
        conn.execute('''DROP TABLE gabriel_identity.action_executions,gabriel_identity.action_decisions,
            gabriel_identity.action_approvals,gabriel_identity.action_requests,
            gabriel_identity.action_policy_state,gabriel_identity.action_policies''')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=6')


def remove_v7(conn):
    remove_v8(conn)
    conn.execute('DROP TRIGGER IF EXISTS require_case_close_approval ON gabriel_identity.cases')
    conn.execute('DROP FUNCTION IF EXISTS gabriel_identity.require_case_close_approval()')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=7')


def remove_v8(conn):
    remove_v9(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.retention_policies') AS t").fetchone()['t'] is not None:
        conn.execute('''DROP TABLE gabriel_identity.retention_events,gabriel_identity.purge_attempts,
            gabriel_identity.purge_approvals,gabriel_identity.purge_requests,gabriel_identity.hold_releases,
            gabriel_identity.legal_holds,gabriel_identity.case_hold_versions,gabriel_identity.retention_policies''')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=8')


def remove_v9(conn):
    remove_v10(conn)
    conn.execute('DROP TRIGGER IF EXISTS require_case_checkpoint ON gabriel_identity.cases')
    conn.execute('DROP FUNCTION IF EXISTS gabriel_identity.require_case_checkpoint()')
    if conn.execute("SELECT to_regclass('gabriel_identity.checkpoint_keys') AS t").fetchone()['t'] is not None:
        conn.execute('''DROP TABLE gabriel_identity.checkpoint_receipts,gabriel_identity.checkpoint_captures,
            gabriel_identity.checkpoint_policies,gabriel_identity.checkpoint_key_revocations,gabriel_identity.checkpoint_keys''')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=9')


def remove_v10(conn):
    remove_v11(conn)
    conn.execute('DROP TRIGGER IF EXISTS require_evidence_insert_epoch ON gabriel_identity.evidence_objects')
    conn.execute('DROP TRIGGER IF EXISTS require_evidence_update_epoch ON gabriel_identity.evidence_objects')
    conn.execute('DROP FUNCTION IF EXISTS gabriel_identity.require_evidence_epoch()')
    if conn.execute("SELECT to_regclass('gabriel_identity.evidence_rewraps') AS t").fetchone()['t']:
        conn.execute('DROP TRIGGER IF EXISTS require_rewrap_result ON gabriel_identity.evidence_rewraps')
    conn.execute('DROP FUNCTION IF EXISTS gabriel_identity.require_rewrap_result()')
    if conn.execute("SELECT to_regclass('gabriel_identity.evidence_key_epochs') AS t").fetchone()['t'] is not None:
        conn.execute('DROP TABLE gabriel_identity.evidence_rewrap_results,gabriel_identity.evidence_rewraps,gabriel_identity.evidence_key_epochs')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=10')


def remove_v11(conn):
    remove_v12(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.browser_leases') AS t").fetchone()['t'] is not None:
        conn.execute('DROP TABLE gabriel_identity.browser_leases')
    conn.execute('DROP FUNCTION IF EXISTS gabriel_identity.require_browser_lease_transition()')
    if conn.execute("SELECT 1 FROM pg_constraint WHERE conname='investigation_tasks_browser_scope'").fetchone():
        conn.execute("DELETE FROM gabriel_identity.case_tasks WHERE task_id IN (SELECT id FROM gabriel_identity.investigation_tasks WHERE resource='browser-observation-v1')")
        conn.execute("DELETE FROM gabriel_identity.investigation_tasks WHERE resource='browser-observation-v1'")
        conn.execute('ALTER TABLE gabriel_identity.investigation_tasks DROP CONSTRAINT investigation_tasks_browser_scope')
        conn.execute("ALTER TABLE gabriel_identity.investigation_tasks ADD CONSTRAINT investigation_tasks_resource_check CHECK (resource='local-inspection-v1')")
        conn.execute("ALTER TABLE gabriel_identity.investigation_tasks ADD CONSTRAINT investigation_tasks_operations_check CHECK (cardinality(operations) BETWEEN 1 AND 2 AND operations <@ ARRAY['capabilities.list','evidence.hash']::text[] AND array_position(operations,NULL) IS NULL)")
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=11')


def remove_v12(conn):
    remove_v13(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.browser_observations') AS t").fetchone()['t'] is not None:
        conn.execute('DROP TABLE gabriel_identity.browser_observation_receipts,gabriel_identity.browser_observations')
        conn.execute('DROP FUNCTION IF EXISTS gabriel_identity.require_browser_observation_receipt()')
        conn.execute('ALTER TABLE gabriel_identity.browser_leases DROP COLUMN intake_enabled')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=12')


def remove_v13(conn):
    remove_v14(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.case_questions') AS t").fetchone()['t'] is not None:
        conn.execute('DROP TABLE gabriel_identity.case_question_answers,gabriel_identity.case_questions,gabriel_identity.case_assignments')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=13')


def remove_v14(conn):
    remove_v15(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.specialist_runs') AS t").fetchone()['t'] is not None:
        conn.execute('DROP TABLE gabriel_identity.specialist_runs')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=14')


def remove_v15(conn):
    remove_v16(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.memory_records') AS t").fetchone()['t'] is not None:
        conn.execute('DROP TABLE gabriel_identity.memory_reviews,gabriel_identity.memory_invalidations,gabriel_identity.memory_resets,gabriel_identity.memory_records')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=15')


def remove_v16(conn):
    remove_v17(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.model_reservations') AS t").fetchone()['t'] is not None:
        conn.execute('''DROP TABLE gabriel_identity.model_investigation_stops,
            gabriel_identity.model_settlements,gabriel_identity.model_dispatch_claims,
            gabriel_identity.model_reservations,gabriel_identity.model_investigations,
            gabriel_identity.model_price_quotes,gabriel_identity.model_budget_policies''')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=16')


def remove_v17(conn):
    remove_v18(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.coordinator_runs') AS t").fetchone()['t'] is not None:
        conn.execute('''DROP TABLE gabriel_identity.coordinator_results,gabriel_identity.coordinator_claims,
            gabriel_identity.coordinator_steps,gabriel_identity.coordinator_sources,
            gabriel_identity.coordinator_stops,gabriel_identity.coordinator_runs''')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=17')


def remove_v18(conn):
    remove_v19(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.model_answer_intents') AS t").fetchone()['t'] is not None:
        conn.execute('DROP TABLE gabriel_identity.model_answer_receipts,gabriel_identity.model_answer_intents')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=18')


def remove_v19(conn):
    remove_v20(conn)
    if conn.execute("SELECT to_regclass('gabriel_identity.provider_onboarding_checks') AS t").fetchone()['t'] is not None:
        conn.execute('DROP TABLE gabriel_identity.provider_onboarding_checks')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=19')


def remove_v20(conn):
    remove_v21(conn)
    applied=conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=20').fetchone()
    if applied:
        conn.execute("DELETE FROM gabriel_identity.specialist_runs WHERE engine_version='specialist-rules-v1'")
        conn.execute('ALTER TABLE gabriel_identity.specialist_runs DROP CONSTRAINT specialist_runs_engine_version_check')
        conn.execute("ALTER TABLE gabriel_identity.specialist_runs ADD CONSTRAINT specialist_runs_engine_version_check CHECK (engine_version='telemetry-health-v1')")
        conn.execute("ALTER TABLE gabriel_identity.specialist_runs ADD CONSTRAINT specialist_runs_role_check CHECK (role='telemetry_health')")
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=20')


def remove_v21(conn):
    remove_v22(conn)
    conn.execute('DROP FUNCTION IF EXISTS gabriel_identity.apply_browser_navigation(uuid,uuid)')
    if conn.execute("SELECT to_regclass('gabriel_identity.browser_navigation_grants') AS t").fetchone()['t'] is not None:
        conn.execute('''DROP TABLE gabriel_identity.browser_navigation_commits,gabriel_identity.browser_navigation_receipts,
            gabriel_identity.browser_navigation_intents,gabriel_identity.browser_navigation_stops,gabriel_identity.browser_navigation_grants''')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=21')


def remove_v22(conn):
    remove_v23(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=22').fetchone():
        conn.execute('ALTER TABLE gabriel_identity.browser_leases DROP CONSTRAINT browser_leases_extension_version_check')
        conn.execute("ALTER TABLE gabriel_identity.browser_leases ADD CONSTRAINT browser_leases_extension_version_check CHECK (extension_version='0.1.0')")
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=22')


def remove_v23(conn):
    remove_v24(conn)
    conn.execute('DROP TABLE IF EXISTS gabriel_identity.attack_pattern_runs')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=23')


def remove_v24(conn):
    remove_v25(conn)
    conn.execute('DROP TABLE IF EXISTS gabriel_identity.browser_event_snapshots')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=24')


def remove_v25(conn):
    remove_v26(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=25').fetchone():
        for table in ('coordinator_results','coordinator_claims','coordinator_steps','coordinator_sources','coordinator_stops'):
            conn.execute('DELETE FROM gabriel_identity.'+table+" WHERE (organization_id,run_id) IN (SELECT organization_id,id FROM gabriel_identity.coordinator_runs WHERE plan_version='local-specialist-coordinator-v2')")
        conn.execute("DELETE FROM gabriel_identity.coordinator_runs WHERE plan_version='local-specialist-coordinator-v2'")
        conn.execute('ALTER TABLE gabriel_identity.coordinator_runs DROP CONSTRAINT coordinator_plan_bounds')
        conn.execute('ALTER TABLE gabriel_identity.coordinator_runs DROP COLUMN input_evidence_id')
        conn.execute("ALTER TABLE gabriel_identity.coordinator_runs ADD CONSTRAINT coordinator_runs_plan_version_check CHECK (plan_version='local-coordinator-v1')")
        conn.execute('ALTER TABLE gabriel_identity.coordinator_runs ADD CONSTRAINT coordinator_runs_max_steps_check CHECK (max_steps BETWEEN 1 AND 2)')
        conn.execute('ALTER TABLE gabriel_identity.coordinator_steps DROP CONSTRAINT coordinator_operation_bounds')
        conn.execute('ALTER TABLE gabriel_identity.coordinator_steps ADD CONSTRAINT coordinator_steps_sequence_check CHECK (sequence BETWEEN 1 AND 2)')
        conn.execute("ALTER TABLE gabriel_identity.coordinator_steps ADD CONSTRAINT coordinator_steps_check CHECK ((sequence=1 AND operation='evidence_inventory') OR (sequence=2 AND operation='telemetry_health'))")
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=25')


def remove_v26(conn):
    remove_v27(conn)
    conn.execute('DROP TABLE IF EXISTS gabriel_identity.browser_specialist_suites')
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=26').fetchone():
        conn.execute('ALTER TABLE gabriel_identity.browser_event_snapshots DROP CONSTRAINT browser_snapshot_case_observation')
        conn.execute('ALTER TABLE gabriel_identity.browser_leases DROP CONSTRAINT browser_leases_extension_version_check')
        conn.execute("ALTER TABLE gabriel_identity.browser_leases ADD CONSTRAINT browser_leases_extension_version_check CHECK (extension_version IN ('0.1.0','0.2.0'))")
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=26')


def remove_v27(conn):
    remove_v28(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=27').fetchone():
        from pathlib import Path
        from gabriel.identity import service
        original=(Path(service.__file__).parent/'schema_v21.sql').read_text()
        original=original[original.index('CREATE FUNCTION gabriel_identity.apply_browser_navigation'):]
        conn.execute(original.replace('CREATE FUNCTION gabriel_identity.apply_browser_navigation','CREATE OR REPLACE FUNCTION gabriel_identity.apply_browser_navigation',1))
        conn.execute('DROP TABLE gabriel_identity.browser_discovered_destinations')
        conn.execute('DROP FUNCTION gabriel_identity.require_discovered_destination()')
        conn.execute('ALTER TABLE gabriel_identity.browser_leases DROP CONSTRAINT browser_leases_extension_version_check')
        conn.execute("ALTER TABLE gabriel_identity.browser_leases ADD CONSTRAINT browser_leases_extension_version_check CHECK (extension_version IN ('0.1.0','0.2.0','0.3.0'))")
        conn.execute('ALTER TABLE gabriel_identity.browser_leases DROP CONSTRAINT browser_lease_lifetime')
        conn.execute('ALTER TABLE gabriel_identity.browser_leases DROP COLUMN discovery_enabled')
        conn.execute('ALTER TABLE gabriel_identity.browser_leases DROP COLUMN scheduled_review_enabled')
        conn.execute("ALTER TABLE gabriel_identity.browser_leases ADD CONSTRAINT browser_leases_check CHECK (expires_at>created_at AND expires_at<=created_at+interval '5 minutes')")
        conn.execute('ALTER TABLE gabriel_identity.browser_navigation_grants DROP CONSTRAINT navigation_grant_lifetime')
        conn.execute("ALTER TABLE gabriel_identity.browser_navigation_grants ADD CONSTRAINT browser_navigation_grants_check CHECK (expires_at>created_at AND expires_at<=created_at+interval '5 minutes')")
        conn.execute('ALTER TABLE gabriel_identity.browser_navigation_grants DROP CONSTRAINT browser_navigation_grants_max_moves_check')
        conn.execute('ALTER TABLE gabriel_identity.browser_navigation_grants ADD CONSTRAINT browser_navigation_grants_max_moves_check CHECK (max_moves BETWEEN 1 AND 20)')
        conn.execute('ALTER TABLE gabriel_identity.browser_navigation_intents DROP CONSTRAINT browser_navigation_intents_sequence_check')
        conn.execute('ALTER TABLE gabriel_identity.browser_navigation_intents ADD CONSTRAINT browser_navigation_intents_sequence_check CHECK (sequence BETWEEN 1 AND 20)')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=27')


def remove_v28(conn):
    remove_v29(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=28').fetchone():
        conn.execute('DROP TRIGGER require_completed_model_ceiling ON gabriel_identity.model_settlements')
        conn.execute('DROP FUNCTION gabriel_identity.require_completed_model_ceiling()')
        conn.execute('ALTER TABLE gabriel_identity.model_settlements DROP CONSTRAINT model_settlements_outcome_check')
        conn.execute('ALTER TABLE gabriel_identity.model_settlements DROP CONSTRAINT model_settlements_check')
        conn.execute("ALTER TABLE gabriel_identity.model_settlements ADD CONSTRAINT model_settlements_outcome_check CHECK (outcome IN ('operator_reported','not_sent'))")
        conn.execute("ALTER TABLE gabriel_identity.model_settlements ADD CONSTRAINT model_settlements_check CHECK ((outcome='not_sent' AND actual_microusd=0 AND receipt_digest IS NULL) OR (outcome='operator_reported' AND receipt_digest IS NOT NULL))")
        conn.execute('ALTER TABLE gabriel_identity.coordinator_runs DROP CONSTRAINT coordinator_plan_bounds')
        conn.execute("ALTER TABLE gabriel_identity.coordinator_runs ADD CONSTRAINT coordinator_plan_bounds CHECK ((plan_version='local-coordinator-v1' AND input_evidence_id IS NULL AND max_steps BETWEEN 1 AND 2) OR (plan_version='local-specialist-coordinator-v2' AND input_evidence_id IS NOT NULL AND max_steps=12))")
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=28')


def remove_v29(conn):
    remove_v30(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=29').fetchone():
        conn.execute('DROP TABLE gabriel_identity.specialist_agent_stops,gabriel_identity.specialist_agent_jobs,gabriel_identity.personal_provider_secrets')
        conn.execute('ALTER TABLE gabriel_identity.model_price_quotes DROP COLUMN purpose')
        conn.execute('ALTER TABLE gabriel_identity.coordinator_runs DROP CONSTRAINT coordinator_plan_bounds')
        conn.execute("ALTER TABLE gabriel_identity.coordinator_runs ADD CONSTRAINT coordinator_plan_bounds CHECK ((plan_version='local-coordinator-v1' AND input_evidence_id IS NULL AND max_steps BETWEEN 1 AND 2) OR (plan_version='local-specialist-coordinator-v2' AND input_evidence_id IS NOT NULL AND max_steps=12) OR (plan_version='browser-ai-coordinator-v1' AND input_evidence_id IS NOT NULL AND max_steps=1))")
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=29')


def remove_v30(conn):
    remove_v31(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=30').fetchone():
        conn.execute('ALTER TABLE gabriel_identity.specialist_agent_jobs DROP COLUMN supervisor_run_id')
        conn.execute('DROP TABLE gabriel_identity.hermes_runs')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=30')


def remove_v31(conn):
    # Roll newer schema descendants back first so historical migration fixtures
    # leave a contiguous prefix, including recently added case-dependent tables.
    remove_v35(conn)
    remove_v34(conn)
    remove_v33(conn)
    remove_v32(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=31').fetchone():
        conn.execute('DROP TRIGGER require_memory_case_purpose ON gabriel_identity.memory_records')
        conn.execute('DROP FUNCTION gabriel_identity.require_memory_case_purpose()')
        conn.execute('DROP TRIGGER require_case_purpose ON gabriel_identity.cases')
        conn.execute('DROP FUNCTION gabriel_identity.require_case_purpose()')
        conn.execute('ALTER TABLE gabriel_identity.cases DROP COLUMN purpose')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=31')


def remove_v32(conn):
    if not conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=32').fetchone():
        return
    # Drop v32-only DeepInfra records that cannot be represented by the v31 schema.
    conn.execute("DELETE FROM gabriel_identity.model_price_quotes WHERE provider='deepinfra'")
    conn.execute("DELETE FROM gabriel_identity.provider_onboarding_checks WHERE provider='deepinfra'")
    conn.execute("DELETE FROM gabriel_identity.personal_provider_secrets WHERE provider='deepinfra'")
    # Restore the v31 provider constraints before deleting the migration row.
    # This is intentionally the inverse of schema_v32.sql, not a shortcut that
    # leaves a database which only appears to have an older migration history.
    conn.execute('''ALTER TABLE gabriel_identity.model_price_quotes
        DROP CONSTRAINT IF EXISTS model_price_quotes_provider_check,
        ADD CONSTRAINT model_price_quotes_provider_check
            CHECK (provider IN ('openrouter','nvidia'))''')
    conn.execute('''ALTER TABLE gabriel_identity.provider_onboarding_checks
        DROP CONSTRAINT IF EXISTS provider_onboarding_checks_provider_check,
        DROP CONSTRAINT IF EXISTS provider_onboarding_checks_status_check,
        DROP CONSTRAINT IF EXISTS provider_onboarding_checks_check,
        ADD CONSTRAINT provider_onboarding_checks_provider_check
            CHECK (provider IN ('openrouter','nvidia')),
        ADD CONSTRAINT provider_onboarding_checks_status_check
            CHECK (status IN ('funding_verified','validation_pending')),
        ADD CONSTRAINT provider_onboarding_checks_check CHECK (
            (provider='openrouter' AND status='funding_verified'
                AND account_available_microusd IS NOT NULL AND account_available_microusd>=18000000
                AND key_available_microusd IS NOT NULL AND key_available_microusd>=18000000)
            OR (provider='nvidia' AND status='validation_pending'
                AND account_available_microusd IS NULL AND key_available_microusd IS NULL)
        )''')
    conn.execute('''ALTER TABLE gabriel_identity.personal_provider_secrets
        DROP CONSTRAINT IF EXISTS personal_provider_secrets_provider_check,
        ADD CONSTRAINT personal_provider_secrets_provider_check
            CHECK (provider='openrouter')''')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=32')


def remove_v33(conn):
    remove_v34(conn)
    if not conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=33').fetchone():
        return
    conn.execute('ALTER TABLE gabriel_identity.specialist_agent_jobs DROP COLUMN provider')
    conn.execute('ALTER TABLE gabriel_identity.hermes_runs DROP COLUMN provider, DROP COLUMN specialist_provider')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=33')


def remove_v34(conn):
    remove_v35(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=34').fetchone():
        conn.execute('DROP TABLE gabriel_identity.mcp_connection_secrets,gabriel_identity.mcp_connections')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=34')


def remove_v35(conn):
    remove_v36(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=35').fetchone():
        conn.execute('ALTER TABLE gabriel_identity.hermes_runs DROP CONSTRAINT hermes_report_answer')
        conn.execute('ALTER TABLE gabriel_identity.hermes_runs DROP COLUMN analyst_question, DROP COLUMN state, DROP COLUMN activity, DROP COLUMN report_answer_evidence_id, DROP COLUMN updated_at')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=35')


def remove_v47(conn):
    remove_v48(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=47').fetchone():
        conn.execute('DROP TABLE gabriel_identity.search_drafts')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=47')


def remove_v48(conn):
    remove_v49(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=48').fetchone():
        conn.execute('DROP TABLE gabriel_identity.detection_proposal_decisions,gabriel_identity.detection_proposals')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=48')


def remove_v49(conn):
    remove_v50(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=49').fetchone():
        conn.execute('DROP TABLE gabriel_identity.oidc_subject_mappings')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=49')


def remove_v50(conn):
    remove_v51(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=50').fetchone():
        conn.execute('DROP TABLE gabriel_identity.ai_sharing_consents')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=50')


def remove_v51(conn):
    remove_v52(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=51').fetchone():
        conn.execute('DROP TABLE gabriel_identity.environment_source_assessments')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=51')


def remove_v52(conn):
    remove_v53(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=52').fetchone():
        conn.execute('DROP TABLE gabriel_identity.environment_control_assessments')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=52')


def remove_v53(conn):
    remove_v54(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=53').fetchone():
        conn.execute('DROP TABLE gabriel_identity.environment_assessment_history')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=53')


def remove_v54(conn):
    remove_v55(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=54').fetchone():
        conn.execute('DROP TABLE gabriel_identity.hunt_playbook_reviews')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=54')


def remove_v55(conn):
    remove_v56(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=55').fetchone():
        conn.execute('''ALTER TABLE gabriel_identity.cases
            DROP COLUMN create_request_key, DROP COLUMN create_request_digest''')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=55')


def remove_v56(conn):
    remove_v57(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=56').fetchone():
        conn.execute('DROP TABLE gabriel_identity.evidence_export_dispositions')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=56')


def remove_v57(conn):
    remove_v58(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=57').fetchone():
        conn.execute('DROP TABLE gabriel_identity.model_answer_review_revisions')
        conn.execute('ALTER TABLE gabriel_identity.model_answer_intents DROP CONSTRAINT model_answer_intent_review_target')
        conn.execute('ALTER TABLE gabriel_identity.model_answer_receipts DROP CONSTRAINT model_answer_receipt_review_target')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=57')


def remove_v58(conn):
    remove_v59(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=58').fetchone():
        conn.execute('''ALTER TABLE gabriel_identity.model_answer_review_revisions
            DROP COLUMN request_id, DROP COLUMN request_digest''')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=58')


def remove_v59(conn):
    remove_v60(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=59').fetchone():
        conn.execute('DROP TABLE gabriel_identity.model_evaluation_followups')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=59')


def remove_v70(conn):
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=70').fetchone():
        conn.execute('DROP INDEX IF EXISTS gabriel_identity.trigger_start_observation')
        conn.execute('''ALTER TABLE gabriel_identity.trigger_starts
            DROP CONSTRAINT IF EXISTS trigger_starts_observation_fk,
            DROP COLUMN IF EXISTS observation_id''')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=70')


def remove_v69(conn):
    remove_v70(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=69').fetchone():
        conn.execute('DROP TABLE gabriel_identity.trigger_starts, gabriel_identity.trigger_controls')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=69')


def remove_v68(conn):
    remove_v69(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=68').fetchone():
        conn.execute('''ALTER TABLE gabriel_identity.browser_observations
            DROP CONSTRAINT IF EXISTS browser_observation_injection_review,
            DROP COLUMN IF EXISTS injection_reviewed,
            DROP COLUMN IF EXISTS injection_suspected,
            DROP COLUMN IF EXISTS injection_signals''')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=68')


def remove_v67(conn):
    remove_v68(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=67').fetchone():
        from pathlib import Path
        from gabriel.identity import service
        prior = Path(service.__file__).with_name('schema_v27.sql').read_text()
        start = prior.index('CREATE FUNCTION gabriel_identity.require_discovered_destination')
        end = prior.index('REVOKE ALL ON FUNCTION gabriel_identity.require_discovered_destination')
        conn.execute(prior[start:end].replace('CREATE FUNCTION', 'CREATE OR REPLACE FUNCTION'))
        conn.execute('ALTER TABLE gabriel_identity.browser_navigation_grants DROP COLUMN discovery_views')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=67')


def remove_v66(conn):
    remove_v67(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=66').fetchone():
        conn.execute("DELETE FROM gabriel_identity.retention_events WHERE event='external_copy_disposition_recorded'")
        conn.execute("""ALTER TABLE gabriel_identity.retention_events DROP CONSTRAINT retention_events_event_check;
ALTER TABLE gabriel_identity.retention_events ADD CONSTRAINT retention_events_event_check CHECK (event IN ('hold_placed','hold_released','purge_proposed','purge_approved','purge_cancelled','purge_prepared','purge_completed','purge_reconciled','purge_aborted'))""")
        conn.execute('DROP TABLE gabriel_identity.report_revocations,gabriel_identity.report_grants')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=66')


def remove_v65(conn):
    remove_v66(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=65').fetchone():
        conn.execute('''ALTER TABLE gabriel_identity.provider_onboarding_checks
            DROP CONSTRAINT IF EXISTS provider_onboarding_checks_status_check,
            DROP CONSTRAINT IF EXISTS provider_onboarding_checks_check''')
        conn.execute("""UPDATE gabriel_identity.provider_onboarding_checks
            SET status='inference_verified'
            WHERE provider='deepinfra' AND status='account_metadata_checked'""")
        conn.execute('''ALTER TABLE gabriel_identity.provider_onboarding_checks
            ADD CONSTRAINT provider_onboarding_checks_status_check
                CHECK (status IN ('funding_verified','inference_verified','validation_pending')),
            ADD CONSTRAINT provider_onboarding_checks_check CHECK (
                (provider='openrouter' AND status='funding_verified'
                    AND account_available_microusd IS NOT NULL AND account_available_microusd>=18000000
                    AND key_available_microusd IS NOT NULL AND key_available_microusd>=18000000)
                OR (provider='deepinfra' AND status='inference_verified'
                    AND account_available_microusd IS NULL AND key_available_microusd IS NULL)
                OR (provider='nvidia' AND status='validation_pending'
                    AND account_available_microusd IS NULL AND key_available_microusd IS NULL)
            )''')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=65')


def remove_v64(conn):
    remove_v65(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=64').fetchone():
        conn.execute('DROP TABLE gabriel_identity.mcp_read_templates')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=64')


def remove_v63(conn):
    remove_v64(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=63').fetchone():
        # A synthetic downgrade cannot preserve rows using the v63-only role.
        conn.execute("DELETE FROM gabriel_identity.mcp_connections WHERE 'malware_memory_exploit'=ANY(roles)")
        conn.execute('ALTER TABLE gabriel_identity.mcp_connections DROP CONSTRAINT mcp_connections_roles_check')
        conn.execute("""ALTER TABLE gabriel_identity.mcp_connections ADD CONSTRAINT mcp_connections_roles_check
            CHECK (cardinality(roles) BETWEEN 1 AND 12 AND roles <@ ARRAY[
                'telemetry_health','alert_triage','incident_scoping','threat_intelligence','threat_hunting',
                'dfir_evidence','detection_engineering','exposure_vulnerability','identity_access',
                'cloud_supply_chain','response_remediation','recovery_learning']::text[])""")
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=63')


def remove_v62(conn):
    remove_v63(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=62').fetchone():
        conn.execute('ALTER TABLE gabriel_identity.browser_leases DROP CONSTRAINT browser_leases_extension_version_check')
        conn.execute("""ALTER TABLE gabriel_identity.browser_leases ADD CONSTRAINT browser_leases_extension_version_check
            CHECK (extension_version IN ('0.1.0','0.2.0','0.3.0','0.4.0'))""")
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=62')


def remove_v61(conn):
    remove_v62(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=61').fetchone():
        conn.execute('''ALTER TABLE gabriel_identity.retention_policies
            DROP COLUMN case_days, DROP COLUMN audit_days, DROP COLUMN backup_days, DROP COLUMN memory_days''')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=61')


def remove_v60(conn):
    remove_v61(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=60').fetchone():
        conn.execute('DROP TABLE gabriel_identity.model_evaluation_followup_assignments')
        conn.execute('REVOKE UPDATE(reviewer_id) ON gabriel_identity.model_evaluation_followups FROM gabriel_identity_app')
        conn.execute('REVOKE USAGE ON SEQUENCE gabriel_identity.environment_assessment_history_id_seq FROM gabriel_identity_app')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=60')


def remove_v46(conn):
    remove_v47(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=46').fetchone():
        conn.execute('DROP INDEX gabriel_identity.audit_events_report_history')
        conn.execute('DROP INDEX gabriel_identity.audit_events_tenant_history')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=46')


def remove_v45(conn):
    remove_v46(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=45').fetchone():
        conn.execute('DROP TABLE gabriel_identity.response_proposal_decisions,gabriel_identity.response_proposals')
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=45')


def remove_v44(conn):
    remove_v45(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=44').fetchone():
        conn.execute('ALTER TABLE gabriel_identity.specialist_runs DROP CONSTRAINT specialist_runs_engine_version_check')
        conn.execute("DELETE FROM gabriel_identity.specialist_runs WHERE role='malware_memory_exploit'")
        conn.execute("ALTER TABLE gabriel_identity.specialist_runs ADD CONSTRAINT specialist_runs_engine_version_check CHECK ((role='telemetry_health' AND engine_version='telemetry-health-v1') OR (engine_version='specialist-rules-v1' AND role IN ('telemetry_health','alert_triage','incident_scoping','threat_intelligence','threat_hunting','dfir_evidence','detection_engineering','exposure_vulnerability','identity_access','cloud_supply_chain','response_remediation','recovery_learning')))")
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=44')

def remove_v43(conn):
    remove_v44(conn)
    if conn.execute('SELECT 1 FROM gabriel_identity.migrations WHERE version=43').fetchone():
        unsupported_runs = """SELECT organization_id,id FROM gabriel_identity.coordinator_runs
            WHERE plan_version='local-specialist-coordinator-v2' AND max_steps=13"""
        conn.execute(f'''DELETE FROM gabriel_identity.model_answer_receipts r
            USING gabriel_identity.model_answer_intents i
            WHERE (r.organization_id,r.case_id,r.reservation_id)=(i.organization_id,i.case_id,i.reservation_id)
            AND (i.organization_id,i.coordinator_run_id) IN ({unsupported_runs})''')
        conn.execute(f'''DELETE FROM gabriel_identity.model_answer_intents i
            WHERE (i.organization_id,i.coordinator_run_id) IN ({unsupported_runs})''')
        conn.execute(f'''DELETE FROM gabriel_identity.specialist_agent_jobs j
            USING gabriel_identity.hermes_runs h
            WHERE (j.organization_id,j.supervisor_run_id)=(h.organization_id,h.run_id)
            AND (h.organization_id,h.run_id) IN ({unsupported_runs})''')
        conn.execute(f'''DELETE FROM gabriel_identity.hermes_runs h
            WHERE (h.organization_id,h.run_id) IN ({unsupported_runs})''')
        conn.execute(f'''DELETE FROM gabriel_identity.coordinator_results r
            USING gabriel_identity.coordinator_claims c
            WHERE (r.organization_id,r.run_id,r.sequence)=(c.organization_id,c.run_id,c.sequence)
            AND (c.organization_id,c.run_id) IN ({unsupported_runs})''')
        conn.execute(f'''DELETE FROM gabriel_identity.coordinator_claims c
            WHERE (c.organization_id,c.run_id) IN ({unsupported_runs})''')
        conn.execute(f'''DELETE FROM gabriel_identity.coordinator_stops s
            WHERE (s.organization_id,s.run_id) IN ({unsupported_runs})''')
        conn.execute(f'''DELETE FROM gabriel_identity.coordinator_sources s
            WHERE (s.organization_id,s.run_id) IN ({unsupported_runs})''')
        conn.execute(f'''DELETE FROM gabriel_identity.coordinator_steps s
            WHERE (s.organization_id,s.run_id) IN ({unsupported_runs})''')
        conn.execute(f'''DELETE FROM gabriel_identity.coordinator_runs r
            WHERE (r.organization_id,r.id) IN ({unsupported_runs})''')
        conn.execute('ALTER TABLE gabriel_identity.coordinator_runs DROP CONSTRAINT coordinator_plan_bounds')
        conn.execute("ALTER TABLE gabriel_identity.coordinator_runs ADD CONSTRAINT coordinator_plan_bounds CHECK ((plan_version='local-coordinator-v1' AND input_evidence_id IS NULL AND max_steps BETWEEN 1 AND 2) OR (plan_version='local-specialist-coordinator-v2' AND input_evidence_id IS NOT NULL AND max_steps=12) OR (plan_version='browser-ai-coordinator-v1' AND input_evidence_id IS NOT NULL AND max_steps=1))")
        conn.execute('ALTER TABLE gabriel_identity.coordinator_steps DROP CONSTRAINT coordinator_operation_bounds')
        conn.execute("ALTER TABLE gabriel_identity.coordinator_steps ADD CONSTRAINT coordinator_operation_bounds CHECK ((sequence=1 AND operation IN ('evidence_inventory','telemetry_health')) OR (sequence=2 AND operation IN ('telemetry_health','alert_triage')) OR (sequence BETWEEN 3 AND 12 AND operation IN ('incident_scoping','threat_intelligence','threat_hunting','dfir_evidence','detection_engineering','exposure_vulnerability','identity_access','cloud_supply_chain','response_remediation','recovery_learning')))")
        conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=43')


def remove_v36(conn):
    remove_v43(conn)
    conn.execute('DROP TABLE IF EXISTS gabriel_identity.finding_escalation_decisions,gabriel_identity.finding_escalation_assignments,gabriel_identity.finding_escalations')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version IN (40,41,42)')
    conn.execute('DROP TABLE IF EXISTS gabriel_identity.case_associations')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version IN (38,39)')
    conn.execute('DROP TABLE IF EXISTS gabriel_identity.action_review_assignments')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=37')
    conn.execute('DROP TABLE IF EXISTS gabriel_identity.case_triage')
    conn.execute('DELETE FROM gabriel_identity.migrations WHERE version=36')
