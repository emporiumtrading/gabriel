CREATE TABLE gabriel_identity.model_evaluation_followups (
    organization_id uuid NOT NULL,
    id uuid NOT NULL,
    case_id uuid NOT NULL,
    follow_up_id text NOT NULL CHECK (follow_up_id ~ '^[a-f0-9]{64}$'),
    evaluator_case_id text NOT NULL CHECK (evaluator_case_id ~ '^[A-Za-z0-9][A-Za-z0-9_.:/-]{0,127}$'),
    priority text NOT NULL CHECK (priority IN ('urgent','review_required')),
    reasons jsonb NOT NULL CHECK (jsonb_typeof(reasons)='array' AND jsonb_array_length(reasons) BETWEEN 1 AND 16),
    corpus_sha256 text NOT NULL CHECK (corpus_sha256 ~ '^[a-f0-9]{64}$'),
    configuration_sha256 text NOT NULL CHECK (configuration_sha256 ~ '^[a-f0-9]{64}$'),
    runs_sha256 text NOT NULL CHECK (runs_sha256 ~ '^[a-f0-9]{64}$'),
    reviews_sha256 text NOT NULL CHECK (reviews_sha256 ~ '^[a-f0-9]{64}$'),
    run_sha256 text CHECK (run_sha256 IS NULL OR run_sha256 ~ '^[a-f0-9]{64}$'),
    review_sha256 text CHECK (review_sha256 IS NULL OR review_sha256 ~ '^[a-f0-9]{64}$'),
    mapped_by uuid NOT NULL,
    mapping_rationale text NOT NULL CHECK (length(btrim(mapping_rationale)) BETWEEN 1 AND 1024),
    reviewer_id uuid NOT NULL,
    status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','reviewed','dismissed')),
    revision integer NOT NULL DEFAULT 1 CHECK (revision BETWEEN 1 AND 2),
    decision_request_id uuid,
    decision_digest text CHECK (decision_digest IS NULL OR decision_digest ~ '^[a-f0-9]{64}$'),
    decision_rationale text,
    decided_by uuid,
    decided_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,id),
    UNIQUE (organization_id,follow_up_id),
    FOREIGN KEY (organization_id,case_id)
        REFERENCES gabriel_identity.cases(organization_id,id),
    FOREIGN KEY (organization_id,mapped_by)
        REFERENCES gabriel_identity.memberships(organization_id,user_id),
    FOREIGN KEY (organization_id,reviewer_id)
        REFERENCES gabriel_identity.memberships(organization_id,user_id),
    FOREIGN KEY (organization_id,decided_by)
        REFERENCES gabriel_identity.memberships(organization_id,user_id),
    CHECK (
        (status='pending' AND revision=1 AND decision_request_id IS NULL
            AND decision_digest IS NULL AND decision_rationale IS NULL
            AND decided_by IS NULL AND decided_at IS NULL)
        OR
        (status IN ('reviewed','dismissed') AND revision=2
            AND decision_request_id IS NOT NULL AND decision_digest IS NOT NULL
            AND decision_digest ~ '^[a-f0-9]{64}$'
            AND decision_rationale IS NOT NULL AND length(btrim(decision_rationale)) BETWEEN 1 AND 1024
            AND decided_by IS NOT NULL AND decided_at IS NOT NULL)
    )
);
CREATE INDEX model_evaluation_followup_queue
    ON gabriel_identity.model_evaluation_followups(organization_id,reviewer_id,status,created_at,id);
CREATE INDEX model_evaluation_followup_case
    ON gabriel_identity.model_evaluation_followups(organization_id,case_id,created_at DESC);
REVOKE ALL ON gabriel_identity.model_evaluation_followups FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.model_evaluation_followups TO gabriel_identity_app;
CREATE TABLE gabriel_identity.model_evaluation_followup_assignments (
    organization_id uuid NOT NULL,
    id uuid NOT NULL,
    follow_up_id uuid NOT NULL,
    revision integer NOT NULL CHECK (revision BETWEEN 1 AND 128),
    reviewer_id uuid NOT NULL,
    assigned_by uuid NOT NULL,
    request_id uuid NOT NULL,
    request_digest text NOT NULL CHECK (request_digest ~ '^[a-f0-9]{64}
REVOKE DELETE,TRUNCATE ON gabriel_identity.model_evaluation_followups FROM gabriel_identity_app;
),
    rationale text NOT NULL CHECK (length(btrim(rationale)) BETWEEN 1 AND 1024),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,id),
    UNIQUE (organization_id,follow_up_id,revision),
    UNIQUE (organization_id,follow_up_id,request_id),
    FOREIGN KEY (organization_id,follow_up_id)
        REFERENCES gabriel_identity.model_evaluation_followups(organization_id,id),
    FOREIGN KEY (organization_id,reviewer_id)
        REFERENCES gabriel_identity.memberships(organization_id,user_id),
    FOREIGN KEY (organization_id,assigned_by)
        REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
CREATE INDEX model_evaluation_followup_assignment_history
    ON gabriel_identity.model_evaluation_followup_assignments(organization_id,follow_up_id,revision DESC);
REVOKE ALL ON gabriel_identity.model_evaluation_followup_assignments FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.model_evaluation_followup_assignments TO gabriel_identity_app;
REVOKE UPDATE,DELETE,TRUNCATE ON gabriel_identity.model_evaluation_followup_assignments FROM gabriel_identity_app;
GRANT UPDATE(reviewer_id,status,revision,decision_request_id,decision_digest,decision_rationale,decided_by,decided_at)
    ON gabriel_identity.model_evaluation_followups TO gabriel_identity_app;
REVOKE DELETE,TRUNCATE ON gabriel_identity.model_evaluation_followups FROM gabriel_identity_app;
