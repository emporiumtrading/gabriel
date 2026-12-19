CREATE TABLE gabriel_identity.model_evaluation_followup_assignments (
    organization_id uuid NOT NULL,
    id uuid NOT NULL,
    follow_up_id uuid NOT NULL,
    revision integer NOT NULL CHECK (revision BETWEEN 1 AND 128),
    reviewer_id uuid NOT NULL,
    assigned_by uuid NOT NULL,
    request_id uuid NOT NULL,
    request_digest text NOT NULL CHECK (request_digest ~ '^[a-f0-9]{64}$'),
    rationale text NOT NULL CHECK (length(btrim(rationale)) BETWEEN 1 AND 1024),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,id),
    UNIQUE (organization_id,follow_up_id,revision),
    UNIQUE (organization_id,follow_up_id,request_id),
    FOREIGN KEY (organization_id,follow_up_id)
        REFERENCES gabriel_identity.model_evaluation_followups(organization_id,id),
    FOREIGN KEY (organization_id,reviewer_id)
        REFERENCES gabriel_identity.memberships(organization_id,user_id),
    FOREIGN KEY (organization_id,assigned_by)
        REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
CREATE INDEX model_evaluation_followup_assignment_history
    ON gabriel_identity.model_evaluation_followup_assignments(organization_id,follow_up_id,revision DESC);
REVOKE ALL ON gabriel_identity.model_evaluation_followup_assignments FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.model_evaluation_followup_assignments TO gabriel_identity_app;
REVOKE UPDATE,DELETE,TRUNCATE ON gabriel_identity.model_evaluation_followup_assignments FROM gabriel_identity_app;

-- Preserve the original reviewer and import time for existing follow-ups.
-- A migration receipt is distinct from a user-submitted reassignment request.
INSERT INTO gabriel_identity.model_evaluation_followup_assignments
    (organization_id,id,follow_up_id,revision,reviewer_id,assigned_by,request_id,
     request_digest,rationale,created_at)
SELECT organization_id,gen_random_uuid(),id,1,reviewer_id,mapped_by,gen_random_uuid(),
       encode(sha256(convert_to(concat_ws('|','v59-import',organization_id,id,
           follow_up_id,reviewer_id,mapped_by),'UTF8')),'hex'),
       'Original reviewer recorded at import before assignment history.',created_at
FROM gabriel_identity.model_evaluation_followups;

GRANT UPDATE(reviewer_id) ON gabriel_identity.model_evaluation_followups TO gabriel_identity_app;

-- INSERT on the history table alone does not allow nextval on its bigserial.
GRANT USAGE ON SEQUENCE gabriel_identity.environment_assessment_history_id_seq TO gabriel_identity_app;
