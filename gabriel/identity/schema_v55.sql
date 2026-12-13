ALTER TABLE gabriel_identity.cases
    ADD COLUMN create_request_id text,
    ADD COLUMN create_request_digest text,
    ADD CONSTRAINT cases_create_request_pair CHECK (
        (create_request_id IS NULL AND create_request_digest IS NULL)
        OR (create_request_id ~ '^[A-Za-z0-9_-]{43}$'
            AND create_request_digest ~ '^[a-f0-9]{64}$')
    );
CREATE UNIQUE INDEX cases_create_request_unique
    ON gabriel_identity.cases(organization_id,created_by,create_request_id)
    WHERE create_request_id IS NOT NULL;
