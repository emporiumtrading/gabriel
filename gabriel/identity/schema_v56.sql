CREATE TABLE gabriel_identity.evidence_export_dispositions (
    organization_id uuid NOT NULL,
    id uuid NOT NULL,
    export_id uuid NOT NULL,
    revision integer NOT NULL CHECK (revision BETWEEN 1 AND 1024),
    recorded_by uuid NOT NULL,
    disposition text NOT NULL CHECK (disposition IN ('reported_disposed','retained','unknown')),
    rationale text NOT NULL CHECK (length(btrim(rationale)) BETWEEN 1 AND 400),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (organization_id,id),
    UNIQUE (organization_id,export_id,revision),
    FOREIGN KEY (organization_id,export_id)
        REFERENCES gabriel_identity.evidence_exports(organization_id,id),
    FOREIGN KEY (organization_id,recorded_by)
        REFERENCES gabriel_identity.memberships(organization_id,user_id)
);
CREATE INDEX evidence_export_dispositions_latest
    ON gabriel_identity.evidence_export_dispositions(organization_id,export_id,revision DESC);
REVOKE ALL ON gabriel_identity.evidence_export_dispositions FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.evidence_export_dispositions TO gabriel_identity_app;
REVOKE UPDATE,DELETE ON gabriel_identity.evidence_export_dispositions FROM gabriel_identity_app;
