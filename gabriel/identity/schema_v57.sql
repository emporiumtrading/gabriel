ALTER TABLE gabriel_identity.model_answer_intents
    ADD CONSTRAINT model_answer_intent_review_target
        UNIQUE (organization_id,case_id,reservation_id,coordinator_run_id);
ALTER TABLE gabriel_identity.model_answer_receipts
    ADD CONSTRAINT model_answer_receipt_review_target
        UNIQUE (organization_id,case_id,reservation_id,evidence_id);

CREATE TABLE gabriel_identity.model_answer_review_revisions (
    organization_id uuid NOT NULL,
    id uuid NOT NULL,
    case_id uuid NOT NULL,
    reservation_id uuid NOT NULL,
    run_id uuid NOT NULL,
    evidence_id uuid NOT NULL,
    revision integer NOT NULL CHECK (revision BETWEEN 1 AND 1024),
    reviewed_by uuid NOT NULL,
    answer_digest text NOT NULL CHECK (answer_digest ~ '^[a-f0-9]{64}$'),
    claim_verdicts jsonb NOT NULL CHECK (jsonb_typeof(claim_verdicts)='object'),
    alternatives_adequate boolean NOT NULL,
    contradictions_adequate boolean NOT NULL,
    uncertainty_adequate boolean NOT NULL,
    decision_justified boolean NOT NULL,
    rationale text NOT NULL CHECK (length(btrim(rationale)) BETWEEN 1 AND 1024),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,id),
    UNIQUE (organization_id,evidence_id,revision),
    FOREIGN KEY (organization_id,case_id,reservation_id,run_id)
        REFERENCES gabriel_identity.model_answer_intents
            (organization_id,case_id,reservation_id,coordinator_run_id),
    FOREIGN KEY (organization_id,case_id,reservation_id,evidence_id)
        REFERENCES gabriel_identity.model_answer_receipts
            (organization_id,case_id,reservation_id,evidence_id),
    FOREIGN KEY (organization_id,reviewed_by)
        REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
CREATE INDEX model_answer_review_history
    ON gabriel_identity.model_answer_review_revisions
        (organization_id,evidence_id,revision DESC);
REVOKE ALL ON gabriel_identity.model_answer_review_revisions FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.model_answer_review_revisions TO gabriel_identity_app;
REVOKE UPDATE,DELETE ON gabriel_identity.model_answer_review_revisions FROM gabriel_identity_app;
