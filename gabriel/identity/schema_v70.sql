-- One changed-capture start per observation, so a retry cannot spend the budget twice.
ALTER TABLE gabriel_identity.trigger_starts
    ADD COLUMN observation_id uuid;
ALTER TABLE gabriel_identity.trigger_starts
    ADD CONSTRAINT trigger_starts_observation_fk
    FOREIGN KEY (organization_id, observation_id)
    REFERENCES gabriel_identity.browser_observations(organization_id, id);
CREATE UNIQUE INDEX trigger_start_observation
    ON gabriel_identity.trigger_starts(organization_id, observation_id)
    WHERE observation_id IS NOT NULL;
