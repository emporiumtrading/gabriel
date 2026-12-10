-- Existing escalations remain untimed; submitting a record never acquires a new deadline retroactively.
ALTER TABLE gabriel_identity.finding_escalations
    ADD COLUMN review_minutes smallint CHECK (review_minutes IN (15,60,240,1440));
