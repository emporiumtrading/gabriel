-- Persist the capture-time injection review so later receipts do not re-read evidence.
ALTER TABLE gabriel_identity.browser_observations
    ADD COLUMN injection_reviewed boolean NOT NULL DEFAULT false,
    ADD COLUMN injection_suspected boolean NOT NULL DEFAULT false,
    ADD COLUMN injection_signals text[] NOT NULL DEFAULT '{}';
ALTER TABLE gabriel_identity.browser_observations
    ADD CONSTRAINT browser_observation_injection_review CHECK (
        cardinality(injection_signals) <= 16
        AND (NOT injection_suspected OR cardinality(injection_signals) > 0)
        AND (injection_reviewed OR (NOT injection_suspected AND injection_signals = '{}'))
    );
