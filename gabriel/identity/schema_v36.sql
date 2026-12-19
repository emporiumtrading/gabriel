CREATE TABLE gabriel_identity.case_triage (
    organization_id uuid NOT NULL,
    case_id uuid NOT NULL,
    revision integer NOT NULL CHECK (revision BETWEEN 1 AND 128),
    assessed_by uuid NOT NULL,
    evidence_id uuid NOT NULL,
    priority text NOT NULL CHECK (priority IN ('unknown','routine','elevated','urgent')),
    exposure text NOT NULL CHECK (exposure IN ('unknown','limited','broad')),
    confidence text NOT NULL CHECK (confidence IN ('unknown','low','medium','high')),
    rationale text NOT NULL CHECK (length(rationale) BETWEEN 1 AND 400),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,case_id,revision),
    FOREIGN KEY (organization_id,case_id,evidence_id) REFERENCES gabriel_identity.evidence_objects(organization_id,case_id,id),
    FOREIGN KEY (organization_id,assessed_by) REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
REVOKE ALL ON gabriel_identity.case_triage FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.case_triage TO gabriel_identity_app;
