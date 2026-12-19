ALTER TABLE gabriel_identity.provider_onboarding_checks
    DROP CONSTRAINT IF EXISTS provider_onboarding_checks_status_check,
    DROP CONSTRAINT IF EXISTS provider_onboarding_checks_check;

UPDATE gabriel_identity.provider_onboarding_checks
    SET status='account_metadata_checked'
    WHERE provider='deepinfra' AND status='inference_verified';

ALTER TABLE gabriel_identity.provider_onboarding_checks
    ADD CONSTRAINT provider_onboarding_checks_status_check
        CHECK (status IN ('funding_verified','account_metadata_checked','validation_pending')),
    ADD CONSTRAINT provider_onboarding_checks_check CHECK (
        (provider='openrouter' AND status='funding_verified'
            AND account_available_microusd IS NOT NULL AND account_available_microusd>=18000000
            AND key_available_microusd IS NOT NULL AND key_available_microusd>=18000000)
        OR (provider='deepinfra' AND status='account_metadata_checked'
            AND account_available_microusd IS NULL AND key_available_microusd IS NULL)
        OR (provider='nvidia' AND status='validation_pending'
            AND account_available_microusd IS NULL AND key_available_microusd IS NULL)
    );
