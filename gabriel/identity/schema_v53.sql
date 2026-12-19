CREATE TABLE gabriel_identity.environment_assessment_history (
    id bigserial PRIMARY KEY,
    organization_id uuid NOT NULL,
    case_id uuid NOT NULL,
    evidence_id uuid NOT NULL,
    assessment_kind text NOT NULL CHECK (assessment_kind IN ('source','control')),
    control_key text CHECK (control_key IS NULL OR control_key ~ '^[a-z][a-z0-9_.-]{0,63}$'),
    revision integer NOT NULL CHECK (revision BETWEEN 1 AND 1000000),
    change_reason text NOT NULL CHECK (length(change_reason) BETWEEN 1 AND 500),
    snapshot jsonb NOT NULL CHECK (jsonb_typeof(snapshot)='object' AND octet_length(snapshot::text)<=8192),
    assessed_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK ((assessment_kind='source' AND control_key IS NULL) OR (assessment_kind='control' AND control_key IS NOT NULL)),
    FOREIGN KEY (organization_id,case_id) REFERENCES gabriel_identity.cases(organization_id,id),
    FOREIGN KEY (organization_id,evidence_id) REFERENCES gabriel_identity.evidence_objects(organization_id,id),
    FOREIGN KEY (organization_id,assessed_by) REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
CREATE INDEX environment_assessment_history_case
    ON gabriel_identity.environment_assessment_history(organization_id,case_id,evidence_id,created_at DESC);
REVOKE ALL ON gabriel_identity.environment_assessment_history FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.environment_assessment_history TO gabriel_identity_app;
