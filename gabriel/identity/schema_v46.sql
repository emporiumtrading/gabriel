CREATE INDEX audit_events_tenant_history
    ON gabriel_identity.audit_events(organization_id,created_at DESC,id DESC);
CREATE INDEX audit_events_report_history
    ON gabriel_identity.audit_events(organization_id,target_id,created_at DESC,id DESC)
    WHERE event='case.report_generated';
