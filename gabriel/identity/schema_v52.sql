CREATE TABLE gabriel_identity.environment_control_assessments (
    organization_id uuid NOT NULL,
    case_id uuid NOT NULL,
    evidence_id uuid NOT NULL,
    control_key text NOT NULL CHECK (control_key ~ '^[a-z][a-z0-9_.-]{0,63}$'),
    control_name text NOT NULL CHECK (length(control_name) BETWEEN 1 AND 120),
    reported_configuration text NOT NULL CHECK (length(reported_configuration) BETWEEN 1 AND 1000),
    reported_effectiveness text NOT NULL CHECK (reported_effectiveness IN ('effective','partial','ineffective','not_assessed')),
    revision integer NOT NULL DEFAULT 1 CHECK (revision BETWEEN 1 AND 1000000),
    assessed_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,case_id,evidence_id,control_key),
    FOREIGN KEY (organization_id,case_id,evidence_id)
        REFERENCES gabriel_identity.environment_source_assessments(organization_id,case_id,evidence_id),
    FOREIGN KEY (organization_id,assessed_by)
        REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
CREATE INDEX environment_control_assessments_case
    ON gabriel_identity.environment_control_assessments(organization_id,case_id,updated_at DESC);
REVOKE ALL ON gabriel_identity.environment_control_assessments FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON gabriel_identity.environment_control_assessments TO gabriel_identity_app;
