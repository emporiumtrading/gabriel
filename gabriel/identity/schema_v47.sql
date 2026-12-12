CREATE TABLE gabriel_identity.search_drafts (
    organization_id uuid NOT NULL,
    id uuid NOT NULL,
    request_id uuid NOT NULL,
    case_id uuid NOT NULL,
    created_by uuid NOT NULL,
    creator_session text NOT NULL CHECK (creator_session ~ '^[a-f0-9]{64}$'),
    source_label text NOT NULL CHECK (length(source_label) BETWEEN 1 AND 80),
    purpose text NOT NULL CHECK (length(purpose) BETWEEN 1 AND 300),
    query_ciphertext bytea NOT NULL CHECK (octet_length(query_ciphertext) BETWEEN 29 AND 4124),
    query_key_id text NOT NULL,
    query_digest text NOT NULL CHECK (query_digest ~ '^[a-f0-9]{64}$'),
    draft_digest text NOT NULL CHECK (draft_digest ~ '^[a-f0-9]{64}$'),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,id),
    UNIQUE (organization_id,request_id),
    FOREIGN KEY (organization_id,case_id) REFERENCES gabriel_identity.cases(organization_id,id),
    FOREIGN KEY (organization_id,created_by) REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
CREATE INDEX search_drafts_case ON gabriel_identity.search_drafts(organization_id,case_id,created_at DESC,id DESC);
CREATE INDEX search_drafts_author ON gabriel_identity.search_drafts(organization_id,created_by,created_at DESC);
REVOKE ALL ON gabriel_identity.search_drafts FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.search_drafts TO gabriel_identity_app;
