# Gabriel controls and release verification

Use the [engineering register](GABRIEL_ENGINEERING_36.md) for scope. Run identity modules inside the configured operator environment. Keep private files outside the checkout.

## 1–3. Source review and continuous integration

Run `python3 tooling/scripts/gabriel_release_review.py --ref HEAD > implementation-review.json` outside the build inputs (redirect to your packet directory). Review the committed revision and inventory digest. The Docker checks constrain both the source and destination of reviewed scripts and the build stage. The regression cases include changed paths, modes and unexpected instructions. Runtime, browser and image workflows now include relevant master pushes. Local static review cannot prove that a hosted job ran.

## 4. Scheduled reports

Use an active owner or administrator session only for managing grants. Write a new private credential file, mount it read-only for the scheduler and record its grant ID. The example ends by revoking the credential after use.

```sh
python -m gabriel.identity.report_grants --token-file "$ADMIN" issue --output "$GRANT" --days 7 --lifetime-days 30
python -m gabriel.identity.report_grants --token-file "$ADMIN" list
python -m gabriel.identity.report_archive "$ARCHIVE" --scheduled --token-file "$GRANT" --days 7 --utc-hour 8 --cadence weekly --template summary
python -m gabriel.identity.report_grants --token-file "$ADMIN" revoke --grant-id "$ID"
```

Only the digest is stored as the credential verifier. A grant permits organization reporting for its fixed lookback and expires in 1–90 days. Issuer eligibility, revocation and restore invalidation still apply. Remove expired private files under local retention policy. Timer installation is separate.

## 5–8. Custody, reconciliation and retirement

* Evidence rotation scans ordered batches of 256 under the existing lock. Test retirement past 4,096 records with the evidence key integration suite. Keep original keys until all holds, backups and external dependencies have been reviewed.
* Freeze a single organization's report directory and run `python -m gabriel.identity.review_provenance archive-inventory "$ARCHIVE"`. Keep the inventory, policy and signatures separately. Use the [offline verification procedure](GABRIEL_OFFLINE_PROVENANCE.md) to detect altered or missing members. Reissue the inventory and signatures for each new snapshot.
* Run `python -m gabriel.identity.budget_cli --token-file "$ADMIN" compare-invoice --period YYYY-MM < "$INVOICE_FILE"` with a UTC settlement month and the [invoice line format](GABRIEL_DEV_VERIFICATION.md#invoice-comparison). Period mode accepts an empty array through 10,000 lines within 2.5 MiB. Inspect unmatched records on both sides and unresolved estimates. This reads local records only.
* Run `python3 tooling/scripts/gabriel_backup_keys.py --key-id "$KEY_ID" --snapshot "$INSTALLATION" "$BACKUP" "$ORIGINAL_KEYS"`. Repeat the snapshot flag for every retained backup (up to 1,024 per invocation). Investigate authentication failures before proceeding. Reconcile the results with the live retirement review and any separately held archives. The tool cannot discover omitted copies or authorize deletion.

### Resume a physical key rollover

After the operator activates the new encryption epoch, retain the old and new keys. Run the following with an authorized administrator session for one organization.

```sh
python -m gabriel.identity.case_cli evidence-rewrap-batch --token-file "$ADMIN" --batch-size 16
```

Repeat while `result.more` is true. The default is 16 objects and the maximum is 64 per call. The command checks for an existing batch lock and starts with outstanding intents. A previously replaced file is verified and receipted. If the old file is verified instead, reconciliation closes the failed intent before a new attempt. If neither file verifies, stop and investigate the original object and keys. After interruption repeat the command with the same active keyring. Each attempt has its own authorization and durable database receipt. Completed purges stay excluded and unresolved dispositions block changes. Holds stay in place. No command here deletes keys or clears holds.

Run the retirement and retained-backup checks separately after a final empty batch. The integration test defaults to five physical objects. Set `GABRIEL_ROLLOVER_OBJECTS=4097` and `REDAMON_TEST_FILE_TIMEOUT=1800` inside the isolated test container for a full boundary drill across 65 generated cases.

## 35–36. Offline release review

Place implementation-review.json, policy.json and signatures.json at the root of the packet. Put the four component reports and remaining [release files](GABRIEL_OFFLINE_PROVENANCE.md) under evidence/. Generate the core image SBOM and recovery report for that exact image. Use separately approved recovery limits. Obtain REVIEW_PIN using the independent checkout procedure in the offline verification guide. Inspect the dashboard in a trusted environment using the candidate's pinned dependencies.

```sh
python -m gabriel.identity.release_dashboard "$PACKET" --source "$COMMIT" --trusted-policy-sha256 "$PIN" --trusted-review-sha256 "$REVIEW_PIN" > review.html
```

Exit 2 means the seven checks did not all pass. Inspect missing, stale and failed rows separately. Recompute the inventory from the trusted checkout and compare it with the supplied file. Review scan details, recovery thresholds and signatures before any independent admission decision.
