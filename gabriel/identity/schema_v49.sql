CREATE TABLE gabriel_identity.oidc_subject_mappings (
    organization_id uuid NOT NULL,
    issuer text NOT NULL CHECK (length(issuer) BETWEEN 9 AND 2048),
    subject text NOT NULL CHECK (length(subject) BETWEEN 1 AND 512),
    user_id uuid NOT NULL,
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,user_id),
    UNIQUE (issuer,subject),
    FOREIGN KEY (organization_id,user_id) REFERENCES gabriel_identity.memberships(organization_id,user_id),
    FOREIGN KEY (organization_id,created_by) REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
REVOKE ALL ON gabriel_identity.oidc_subject_mappings FROM PUBLIC;
GRANT SELECT,INSERT,DELETE ON gabriel_identity.oidc_subject_mappings TO gabriel_identity_app;
