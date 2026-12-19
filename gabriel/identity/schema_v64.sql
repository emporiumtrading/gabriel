CREATE TABLE gabriel_identity.mcp_read_templates (
    organization_id uuid NOT NULL,
    connection_id uuid NOT NULL,
    id uuid NOT NULL,
    name text NOT NULL CHECK (name ~ '^[a-z][a-z0-9_.-]{2,63}$'),
    tool text NOT NULL CHECK (tool ~ '^[a-z][a-z0-9_.-]{2,63}$'),
    arguments text NOT NULL CHECK (octet_length(arguments) BETWEEN 2 AND 4096),
    argument_digest text NOT NULL CHECK (argument_digest ~ '^[a-f0-9]{64}$'),
    created_by uuid NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_by uuid,
    revoked_at timestamptz,
    PRIMARY KEY (organization_id,id),
    UNIQUE (organization_id,connection_id,name),
    FOREIGN KEY (organization_id,connection_id) REFERENCES gabriel_identity.mcp_connections(organization_id,id) ON DELETE CASCADE,
    FOREIGN KEY (organization_id,created_by) REFERENCES gabriel_identity.users(organization_id,id),
    FOREIGN KEY (organization_id,revoked_by) REFERENCES gabriel_identity.users(organization_id,id),
    CHECK ((revoked_at IS NULL AND revoked_by IS NULL) OR (revoked_at IS NOT NULL AND revoked_by IS NOT NULL))
);
CREATE INDEX mcp_read_templates_active_role_read
    ON gabriel_identity.mcp_read_templates (organization_id,connection_id,created_at,id)
    WHERE revoked_at IS NULL;
REVOKE ALL ON gabriel_identity.mcp_read_templates FROM PUBLIC;
GRANT SELECT,INSERT ON gabriel_identity.mcp_read_templates TO gabriel_identity_app;
GRANT UPDATE (revoked_by,revoked_at) ON gabriel_identity.mcp_read_templates TO gabriel_identity_app;
