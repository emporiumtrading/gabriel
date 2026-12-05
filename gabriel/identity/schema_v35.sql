ALTER TABLE gabriel_identity.hermes_runs
    ADD COLUMN analyst_question text
        CHECK (analyst_question IS NULL OR length(analyst_question) BETWEEN 1 AND 1024),
    ADD COLUMN state text NOT NULL DEFAULT 'needs_review'
        CHECK (state IN ('queued','planning','delegating','reporting','completed','bounded','stopped','needs_review')),
    ADD COLUMN activity jsonb NOT NULL DEFAULT '{"stage":"queued","delegated_roles":[],"specialists":[]}'::jsonb
        CHECK (jsonb_typeof(activity)='object'),
    ADD COLUMN report_answer_evidence_id uuid,
    ADD COLUMN updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    ADD CONSTRAINT hermes_report_answer FOREIGN KEY (organization_id,report_answer_evidence_id)
        REFERENCES gabriel_identity.evidence_objects(organization_id,id);

UPDATE gabriel_identity.hermes_runs
    SET activity='{"stage":"needs_review","delegated_roles":[],"specialists":[]}'::jsonb;
ALTER TABLE gabriel_identity.hermes_runs ALTER COLUMN state SET DEFAULT 'queued';

REVOKE ALL ON gabriel_identity.hermes_runs FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON gabriel_identity.hermes_runs TO gabriel_identity_app;
