CREATE TABLE gabriel_identity.finding_escalations (
    organization_id uuid NOT NULL,
    id uuid NOT NULL,
    case_id uuid NOT NULL,
    triage_revision integer NOT NULL,
    requester_id uuid NOT NULL,
    reviewer_id uuid NOT NULL,
    rationale text NOT NULL CHECK (length(rationale) BETWEEN 1 AND 400),
    next_step text NOT NULL CHECK (length(next_step) BETWEEN 1 AND 300),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,id),
    UNIQUE (organization_id,id,reviewer_id),
    UNIQUE (organization_id,case_id,triage_revision),
    CHECK (requester_id <> reviewer_id),
    FOREIGN KEY (organization_id,case_id,triage_revision) REFERENCES gabriel_identity.case_triage(organization_id,case_id,revision),
    FOREIGN KEY (organization_id,requester_id) REFERENCES gabriel_identity.memberships(organization_id,user_id),
    FOREIGN KEY (organization_id,reviewer_id) REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
CREATE INDEX finding_escalations_queue ON gabriel_identity.finding_escalations(organization_id,created_at DESC,id);
CREATE INDEX finding_escalations_requester ON gabriel_identity.finding_escalations(organization_id,requester_id,created_at DESC,id);
CREATE TABLE gabriel_identity.finding_escalation_decisions (
    organization_id uuid NOT NULL,
    escalation_id uuid NOT NULL,
    reviewer_id uuid NOT NULL,
    decision text NOT NULL CHECK (decision IN ('acknowledged','declined')),
    rationale text NOT NULL CHECK (length(rationale) BETWEEN 1 AND 400),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,escalation_id),
    FOREIGN KEY (organization_id,escalation_id,reviewer_id)
        REFERENCES gabriel_identity.finding_escalations(organization_id,id,reviewer_id)
);
REVOKE ALL ON gabriel_identity.finding_escalations,gabriel_identity.finding_escalation_decisions FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.finding_escalations,gabriel_identity.finding_escalation_decisions TO gabriel_identity_app;
