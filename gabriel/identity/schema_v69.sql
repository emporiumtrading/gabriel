CREATE TABLE gabriel_identity.trigger_controls (
    organization_id uuid NOT NULL,
    case_id uuid NOT NULL,
    paused boolean NOT NULL DEFAULT false,
    stopped boolean NOT NULL DEFAULT false,
    budget_remaining integer NOT NULL DEFAULT 8 CHECK (budget_remaining BETWEEN 0 AND 32),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, case_id),
    FOREIGN KEY (organization_id, case_id) REFERENCES gabriel_identity.cases(organization_id, id)
);
CREATE TABLE gabriel_identity.trigger_starts (
    organization_id uuid NOT NULL,
    id uuid NOT NULL,
    case_id uuid NOT NULL,
    kind text NOT NULL CHECK (kind IN (
        'changed_capture','new_alert_row','coverage_gap','stale_tab','lost_lease',
        'specialist_disagreement','unanswered_question','memory_expired','memory_corrected')),
    source text NOT NULL CHECK (length(source) BETWEEN 1 AND 64),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 240),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id, id),
    FOREIGN KEY (organization_id, case_id) REFERENCES gabriel_identity.cases(organization_id, id)
);
REVOKE ALL ON gabriel_identity.trigger_controls, gabriel_identity.trigger_starts FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON gabriel_identity.trigger_controls TO gabriel_identity_app;
GRANT SELECT, INSERT ON gabriel_identity.trigger_starts TO gabriel_identity_app;
