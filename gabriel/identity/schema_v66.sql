CREATE TABLE gabriel_identity.report_grants (
    organization_id uuid NOT NULL,
    id uuid NOT NULL,
    issued_by uuid NOT NULL,
    token_digest text NOT NULL UNIQUE CHECK (token_digest ~ '^[a-f0-9]{64}$'),
    window_days integer NOT NULL CHECK (window_days IN (1,7,30,90)),
    issued_at timestamptz NOT NULL,
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,id),
    FOREIGN KEY (organization_id,issued_by) REFERENCES gabriel_identity.memberships(organization_id,user_id),
    CHECK (expires_at > issued_at AND expires_at <= issued_at + interval '2160 hours')
);
CREATE TABLE gabriel_identity.report_revocations (
    organization_id uuid NOT NULL,
    grant_id uuid NOT NULL,
    revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,grant_id),
    FOREIGN KEY (organization_id,grant_id) REFERENCES gabriel_identity.report_grants(organization_id,id)
);
REVOKE ALL ON gabriel_identity.report_grants, gabriel_identity.report_revocations FROM PUBLIC;
GRANT SELECT, INSERT ON gabriel_identity.report_grants, gabriel_identity.report_revocations TO gabriel_identity_app;

ALTER TABLE gabriel_identity.retention_events DROP CONSTRAINT retention_events_event_check;
ALTER TABLE gabriel_identity.retention_events ADD CONSTRAINT retention_events_event_check CHECK (event IN ('hold_placed','hold_released','purge_proposed','purge_approved','purge_cancelled','purge_prepared','purge_completed','purge_reconciled','purge_aborted','external_copy_disposition_recorded'));
