ALTER TABLE gabriel_identity.model_answer_review_revisions
    ADD COLUMN request_id uuid,
    ADD COLUMN request_digest text
        CHECK (request_digest IS NULL OR request_digest ~ '^[a-f0-9]{64}$');

-- Historical revisions predate request IDs. Use each immutable row ID as its
-- one-time migration value; new writes use a client form UUID and a payload digest.
UPDATE gabriel_identity.model_answer_review_revisions
    SET request_id=id
    WHERE request_id IS NULL;

ALTER TABLE gabriel_identity.model_answer_review_revisions
    ALTER COLUMN request_id SET NOT NULL;

CREATE UNIQUE INDEX model_answer_review_submission_idempotency
    ON gabriel_identity.model_answer_review_revisions
        (organization_id,evidence_id,reviewed_by,request_id);
