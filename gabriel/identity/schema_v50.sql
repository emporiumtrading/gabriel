CREATE TABLE gabriel_identity.ai_sharing_consents (
    organization_id uuid NOT NULL,
    run_id uuid NOT NULL,
    case_id uuid NOT NULL,
    granted_by uuid NOT NULL,
    consent_version text NOT NULL CHECK (consent_version='hermes-ai-sharing-v1'),
    consent_scope jsonb NOT NULL CHECK (jsonb_typeof(consent_scope)='object' AND octet_length(consent_scope::text)<=8192),
    scope_digest text NOT NULL CHECK (scope_digest ~ '^[a-f0-9]{64}$'),
    granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    revoked_by uuid,
    PRIMARY KEY (organization_id,run_id),
    FOREIGN KEY (organization_id,run_id) REFERENCES gabriel_identity.hermes_runs(organization_id,run_id),
    FOREIGN KEY (organization_id,case_id) REFERENCES gabriel_identity.cases(organization_id,id),
    FOREIGN KEY (organization_id,granted_by) REFERENCES gabriel_identity.memberships(organization_id,user_id),
    FOREIGN KEY (organization_id,revoked_by) REFERENCES gabriel_identity.memberships(organization_id,user_id),
    CHECK ((revoked_at IS NULL AND revoked_by IS NULL) OR
           (revoked_at IS NOT NULL AND revoked_by IS NOT NULL AND revoked_at>=granted_at))
);
CREATE INDEX ai_sharing_consents_case ON gabriel_identity.ai_sharing_consents(organization_id,case_id,granted_at DESC);
REVOKE ALL ON gabriel_identity.ai_sharing_consents FROM PUBLIC;
GRANT SELECT,INSERT,UPDATE ON gabriel_identity.ai_sharing_consents TO gabriel_identity_app;
