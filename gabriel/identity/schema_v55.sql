ALTER TABLE gabriel_identity.cases
    ADD COLUMN create_request_key text,
    ADD COLUMN create_request_digest text,
    ADD CONSTRAINT cases_create_request_pair CHECK (
        (create_request_key IS NULL AND create_request_digest IS NULL)
        OR (create_request_key ~ '^[a-f0-9]{64}
            AND create_request_digest ~ '^[a-f0-9]{64}$')
    );
CREATE UNIQUE INDEX cases_create_request_unique
    ON gabriel_identity.cases(organization_id,created_by,create_request_key)
    WHERE create_request_key IS NOT NULL;

            AND create_request_digest ~ '^[a-f0-9]{64}$')
    );
CREATE UNIQUE INDEX cases_create_request_unique
    ON gabriel_identity.cases(organization_id,created_by,create_request_key)
    WHERE create_request_key IS NOT NULL;
