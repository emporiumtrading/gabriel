CREATE TABLE gabriel_identity.hunt_playbook_reviews (
    id bigserial PRIMARY KEY,
    organization_id uuid NOT NULL,
    playbook_id text NOT NULL CHECK (playbook_id ~ '^[a-z0-9][a-z0-9-]{0,63}$'),
    playbook_version text NOT NULL CHECK (playbook_version ~ '^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}$'),
    registry_version text NOT NULL CHECK (length(registry_version) BETWEEN 1 AND 80),
    manifest_digest text NOT NULL CHECK (manifest_digest ~ '^[a-f0-9]{64}$'),
    state text NOT NULL CHECK (state IN ('approved','rejected','revoked')),
    rationale text NOT NULL CHECK (length(rationale) BETWEEN 1 AND 500),
    decided_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (organization_id,decided_by)
        REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
CREATE INDEX hunt_playbook_reviews_latest
    ON gabriel_identity.hunt_playbook_reviews(organization_id,playbook_id,created_at DESC,id DESC);
REVOKE ALL ON gabriel_identity.hunt_playbook_reviews FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.hunt_playbook_reviews TO gabriel_identity_app;
GRANT USAGE,SELECT ON SEQUENCE gabriel_identity.hunt_playbook_reviews_id_seq TO gabriel_identity_app;
