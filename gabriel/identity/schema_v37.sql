CREATE TABLE gabriel_identity.action_review_assignments (
    organization_id uuid NOT NULL,
    request_id uuid NOT NULL,
    revision integer NOT NULL CHECK (revision BETWEEN 1 AND 128),
    reviewer_id uuid NOT NULL,
    assigned_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,request_id,revision),
    FOREIGN KEY (organization_id,request_id) REFERENCES gabriel_identity.action_requests(organization_id,id),
    FOREIGN KEY (organization_id,reviewer_id) REFERENCES gabriel_identity.memberships(organization_id,user_id),
    FOREIGN KEY (organization_id,assigned_by) REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
REVOKE ALL ON gabriel_identity.action_review_assignments FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.action_review_assignments TO gabriel_identity_app;
