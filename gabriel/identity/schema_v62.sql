-- Preserve prior lease receipts while accepting the interruption-aware package.
ALTER TABLE gabriel_identity.browser_leases DROP CONSTRAINT browser_leases_extension_version_check;
ALTER TABLE gabriel_identity.browser_leases ADD CONSTRAINT browser_leases_extension_version_check
    CHECK (extension_version IN ('0.1.0','0.2.0','0.3.0','0.4.0','0.4.1'));
