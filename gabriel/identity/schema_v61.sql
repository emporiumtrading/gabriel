-- Legacy evidence floors remain intact. Companion policies are review windows
-- except for the memory ceiling, which limits actual retrieval.
ALTER TABLE gabriel_identity.retention_policies
    ADD COLUMN case_days integer NOT NULL DEFAULT 30 CHECK (case_days BETWEEN 1 AND 3650),
    ADD COLUMN audit_days integer NOT NULL DEFAULT 90 CHECK (audit_days BETWEEN 1 AND 3650),
    ADD COLUMN backup_days integer NOT NULL DEFAULT 7 CHECK (backup_days BETWEEN 1 AND 3650),
    ADD COLUMN memory_days integer NOT NULL DEFAULT 30 CHECK (memory_days BETWEEN 1 AND 30);
