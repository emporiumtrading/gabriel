CREATE TABLE gabriel_identity.finding_escalation_assignments (
    organization_id uuid NOT NULL,
    escalation_id uuid NOT NULL,
    revision smallint NOT NULL CHECK (revision BETWEEN 1 AND 32),
    reviewer_id uuid NOT NULL,
    recorded_by uuid NOT NULL,
    rationale text,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,escalation_id,revision),
    UNIQUE (organization_id,escalation_id,revision,reviewer_id),
    CHECK (reviewer_id <> recorded_by),
    CHECK ((revision=1 AND rationale IS NULL) OR
           (revision>1 AND rationale IS NOT NULL AND length(rationale) BETWEEN 1 AND 400)),
    FOREIGN KEY (organization_id,escalation_id)
        REFERENCES gabriel_identity.finding_escalations(organization_id,id),
    FOREIGN KEY (organization_id,reviewer_id) REFERENCES gabriel_identity.memberships(organization_id,user_id),
    FOREIGN KEY (organization_id,recorded_by) REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
INSERT INTO gabriel_identity.finding_escalation_assignments
    (organization_id,escalation_id,revision,reviewer_id,recorded_by,created_at)
    SELECT organization_id,id,1,reviewer_id,requester_id,created_at
    FROM gabriel_identity.finding_escalations;

ALTER TABLE gabriel_identity.finding_escalation_decisions ADD COLUMN assignment_revision smallint NOT NULL DEFAULT 1;
ALTER TABLE gabriel_identity.finding_escalation_decisions ADD CONSTRAINT finding_decision_assignment_fk
    FOREIGN KEY (organization_id,escalation_id,assignment_revision,reviewer_id)
    REFERENCES gabriel_identity.finding_escalation_assignments(organization_id,escalation_id,revision,reviewer_id);
DO $$
DECLARE prior_constraint name;
BEGIN
    SELECT conname INTO STRICT prior_constraint FROM pg_constraint
        WHERE contype='f' AND conrelid='gabriel_identity.finding_escalation_decisions'::regclass
        AND confrelid='gabriel_identity.finding_escalations'::regclass;
    EXECUTE format('ALTER TABLE gabriel_identity.finding_escalation_decisions DROP CONSTRAINT %I',prior_constraint);
END $$;
REVOKE ALL ON gabriel_identity.finding_escalation_assignments FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.finding_escalation_assignments TO gabriel_identity_app;
