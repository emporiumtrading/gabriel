-- Existing candidate links had no structured confidence; never infer a backfilled judgment.
ALTER TABLE gabriel_identity.case_associations
    ADD COLUMN review_confidence text NOT NULL DEFAULT 'unassessed',
    ADD CONSTRAINT case_association_review_confidence_check
        CHECK (review_confidence IN ('unassessed','low','moderate','high')
            AND (state <> 'withdrawn' OR review_confidence = 'unassessed'));
