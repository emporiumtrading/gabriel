CREATE TABLE gabriel_identity.environment_source_assessments (
    organization_id uuid NOT NULL,
    case_id uuid NOT NULL,
    evidence_id uuid NOT NULL,
    reported_owner text NOT NULL CHECK (length(reported_owner) BETWEEN 1 AND 200),
    coverage text NOT NULL CHECK (coverage IN ('complete','partial','unknown')),
    authority text NOT NULL CHECK (authority IN ('confirmed','limited','unverified')),
    freshness text NOT NULL CHECK (freshness IN ('current','stale','unknown')),
    effectiveness text NOT NULL CHECK (effectiveness IN ('effective','partial','ineffective','not_assessed')),
    discrepancy_review text NOT NULL CHECK (length(discrepancy_review) BETWEEN 1 AND 500),
    recovery_dependencies text NOT NULL CHECK (length(recovery_dependencies) BETWEEN 1 AND 500),
    revision integer NOT NULL DEFAULT 1 CHECK (revision BETWEEN 1 AND 1000000),
    assessed_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,case_id,evidence_id),
    FOREIGN KEY (organization_id,case_id) REFERENCES gabriel_identity.cases(organization_id,id),
    FOREIGN KEY (organization_id,evidence_id) REFERENCES gabriel_identity.evidence_objects(organization_id,id),
    FOREIGN KEY (organization_id,assessed_by) REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
CREATE INDEX environment_source_assessments_case ON gabriel_identity.environment_source_assessments(organization_id,case_id,updated_at DESC);
REVOKE ALL ON gabriel_identity.environment_source_assessments FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON gabriel_identity.environment_source_assessments TO gabriel_identity_app;
