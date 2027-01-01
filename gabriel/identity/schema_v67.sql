-- Existing approvals retain the original 20-view boundary, including the starting page.
ALTER TABLE gabriel_identity.browser_navigation_grants
    ADD COLUMN discovery_views integer NOT NULL DEFAULT 20
    CHECK (discovery_views = 20 OR (discovery_views = 32 AND contract_version = 'operator-discovered-readonly-v1'));

CREATE OR REPLACE FUNCTION gabriel_identity.require_discovered_destination() RETURNS trigger
LANGUAGE plpgsql SET search_path=pg_catalog AS $$
DECLARE g gabriel_identity.browser_navigation_grants%ROWTYPE;
        l gabriel_identity.browser_leases%ROWTYPE;
BEGIN
    PERFORM pg_advisory_xact_lock(hashtextextended(NEW.organization_id::text,73582302));
    SELECT * INTO g FROM gabriel_identity.browser_navigation_grants WHERE organization_id=NEW.organization_id AND id=NEW.grant_id;
    SELECT * INTO l FROM gabriel_identity.browser_leases WHERE organization_id=NEW.organization_id AND id=g.lease_id;
    IF g.id IS NULL OR l.id IS NULL OR g.contract_version<>'operator-discovered-readonly-v1'
        OR NOT l.discovery_enabled OR NOT l.scheduled_review_enabled OR NOT l.intake_enabled
        OR l.state<>'active' OR g.expires_at<=clock_timestamp() OR l.expires_at<=clock_timestamp()
        OR NEW.created_by<>l.issued_by OR NEW.source_url<>l.page_url
        OR NEW.destination_url NOT LIKE 'https://%'
        OR split_part(NEW.destination_url,'/',3)<>split_part(l.page_url,'/',3) THEN
        RAISE EXCEPTION 'discovery_destination_not_admitted' USING ERRCODE='23514';
    END IF;
    IF NOT EXISTS(SELECT 1 FROM gabriel_identity.browser_discovered_destinations d
        WHERE d.organization_id=NEW.organization_id AND d.grant_id=NEW.grant_id AND d.destination_url=NEW.destination_url)
        AND (SELECT count(*) FROM gabriel_identity.browser_discovered_destinations d
             WHERE d.organization_id=NEW.organization_id AND d.grant_id=NEW.grant_id)>=g.discovery_views-1 THEN
        RAISE EXCEPTION 'discovery_page_limit' USING ERRCODE='23514';
    END IF;
    RETURN NEW;
END;
$$;
