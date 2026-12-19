CREATE TABLE gabriel_identity.case_associations (
    organization_id uuid NOT NULL,
    case_a uuid NOT NULL,
    case_b uuid NOT NULL,
    revision integer NOT NULL CHECK (revision BETWEEN 1 AND 64),
    evidence_a uuid NOT NULL,
    evidence_b uuid NOT NULL,
    reviewer_id uuid NOT NULL,
    state text NOT NULL CHECK (state IN ('candidate','withdrawn')),
    rationale text NOT NULL CHECK (length(rationale) BETWEEN 1 AND 400),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (case_a < case_b),
    PRIMARY KEY (organization_id,case_a,case_b,revision),
    FOREIGN KEY (organization_id,case_a,evidence_a) REFERENCES gabriel_identity.evidence_objects(organization_id,case_id,id),
    FOREIGN KEY (organization_id,case_b,evidence_b) REFERENCES gabriel_identity.evidence_objects(organization_id,case_id,id),
    FOREIGN KEY (organization_id,reviewer_id) REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
CREATE INDEX case_associations_reverse ON gabriel_identity.case_associations(organization_id,case_b,case_a,revision DESC);
REVOKE ALL ON gabriel_identity.case_associations FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.case_associations TO gabriel_identity_app;
