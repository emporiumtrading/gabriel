ALTER TABLE gabriel_identity.mcp_connections
    DROP CONSTRAINT mcp_connections_roles_check,
    ADD CONSTRAINT mcp_connections_roles_check
        CHECK (cardinality(roles) BETWEEN 1 AND 13 AND roles <@ ARRAY[
            'telemetry_health','alert_triage','incident_scoping','threat_intelligence','threat_hunting',
            'dfir_evidence','detection_engineering','exposure_vulnerability','identity_access',
            'cloud_supply_chain','response_remediation','recovery_learning','malware_memory_exploit']::text[]);
