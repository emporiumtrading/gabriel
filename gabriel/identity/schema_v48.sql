CREATE TABLE gabriel_identity.detection_proposals (
    organization_id uuid NOT NULL,
    id uuid NOT NULL,
    request_id uuid NOT NULL,
    case_id uuid NOT NULL,
    requested_by uuid NOT NULL,
    requester_session text NOT NULL CHECK (requester_session ~ '^[a-f0-9]{64}$'),
    payload jsonb NOT NULL CHECK (jsonb_typeof(payload)='object' AND octet_length(payload::text)<=65536),
    digest text NOT NULL CHECK (digest ~ '^[a-f0-9]{64}$'),
    state text NOT NULL CHECK (state IN ('draft_submitted','accepted_for_planning','declined')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    expires_at timestamptz NOT NULL,
    PRIMARY KEY (organization_id,id),
    UNIQUE (organization_id,request_id),
    FOREIGN KEY (organization_id,case_id) REFERENCES gabriel_identity.cases(organization_id,id),
    FOREIGN KEY (organization_id,requested_by) REFERENCES gabriel_identity.memberships(organization_id,user_id),
    CHECK (expires_at>created_at AND expires_at<=created_at+interval '1 hour')
);
CREATE INDEX detection_proposal_case ON gabriel_identity.detection_proposals(organization_id,case_id,created_at DESC,id DESC);
CREATE INDEX detection_proposal_requester ON gabriel_identity.detection_proposals(organization_id,requested_by,created_at DESC);

CREATE TABLE gabriel_identity.detection_proposal_decisions (
    organization_id uuid NOT NULL,
    id uuid NOT NULL,
    proposal_id uuid NOT NULL,
    reviewer_id uuid NOT NULL,
    reviewer_session text NOT NULL CHECK (reviewer_session ~ '^[a-f0-9]{64}$'),
    proposal_digest text NOT NULL CHECK (proposal_digest ~ '^[a-f0-9]{64}$'),
    decision text NOT NULL CHECK (decision IN ('accept_for_planning','decline')),
    rationale text NOT NULL CHECK (length(rationale) BETWEEN 1 AND 400),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,id),
    UNIQUE (organization_id,proposal_id),
    FOREIGN KEY (organization_id,proposal_id) REFERENCES gabriel_identity.detection_proposals(organization_id,id),
    FOREIGN KEY (organization_id,reviewer_id) REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
REVOKE ALL ON gabriel_identity.detection_proposals,gabriel_identity.detection_proposal_decisions FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.detection_proposals,gabriel_identity.detection_proposal_decisions TO gabriel_identity_app;
GRANT UPDATE(state) ON gabriel_identity.detection_proposals TO gabriel_identity_app;
