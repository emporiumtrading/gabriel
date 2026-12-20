# Gabriel operations verification, items 25–34

Use the generated labs with synthetic organizations only. The local controller assumes POSIX, Docker Compose v2 and the pinned dependencies in the repository. The commands below do not provision live accounts, deliver notifications externally, authorize deletion or approve a production release.

## Identity and organization controls

**25. Managed recovery** — The isolated `test_operations_readiness_integration.py` creates an analyst, validates signed tokens from an offline issuer and replaces the directory subject under administrator control. It checks denial for missing MFA, wrong issuer and unlinked subjects, revocation of local and federated sessions, and preservation of the analyst role. The test exercises the application's side of recovery. It cannot certify a provider's lost-device procedure.

**26. Organization configuration versions** — Run the first command in the identity operator environment with the application DSN file configured and a private owner or administrator session file. The optional offset-aware timestamp selects the latest policy revisions recorded at or before that time. Omit it for the current snapshot.

```sh
python -m gabriel.identity.operations configuration --token-file "$SESSION" --as-of "$UTC_INSTANT"
python -m gabriel.identity.operations reconcile-records --token-file "$SESSION"
```

The first command reconstructs retention (including the historic floor), closure approval, checkpoint and budget settings in one database query. A missing explicit policy is null. The SHA-256 covers organization ID and recorded settings including version identifiers. It excludes query time so two unchanged snapshots compare equal. Compare the policy objects to inspect drift. Existing policy-specific commands remain responsible for applying new revisions. This snapshot does not encode private keys, membership, credentials or a complete database restore point.

**27. Reconciliation** — The second command reports pending purges under active holds, pending and failed exports, unresolved external copies, disposal reports on currently held cases and outstanding copies after primary removal. It also identifies evidence without a policy, held and unheld ready evidence past the longest recorded retention floor, and associated outstanding export copies. Passing the floor does not grant disposal permission. Counts can overlap. A hold can postdate a disposal report. Investigate the relevant cases before drawing conclusions. No external deletion is inferred. Migration 66 admits the existing external disposition event into the retention audit table.

**28. Multi-tenant load** — The same integration file runs four independent fixture organizations concurrently with distinct policies. Each client repeatedly checks both configuration and reconciliation, at least 40 pairs per client. Set `GABRIEL_GENERATED_LOAD_SECONDS=60` inside the disposable identity test container for the longer run (10 by default, 300 maximum). Use the strict per-file Docker test runner. This tests cross-organization isolation under repeated reads, without estimating production capacity.

## Monitoring and diagnostics

**29, 30 and 34.** Sample an existing installation with a locally chosen threshold.

```sh
python3 tooling/scripts/gabriel_install.py monitor "$INSTALL" --warn-percent 85
```

The controller samples PostgreSQL clients, maximum connections and database bytes, plus filesystem utilization for the controller, database and evidence volumes. It also samples peak CPU and memory percentages across currently running project containers at that instant. Docker CPU is expressed relative to one core and may exceed 100%. Filesystem percentages include other occupants of the same filesystem. The operator probe launches a transient container without starting dependencies. Use an initialized, running project.

Exit 0 means no threshold was reached. Exit 2 and JSON alerts indicate a reached threshold or unavailable metric, with suggested next actions. Exit 1 indicates a controller failure. The installer atomically records the most recent aggregate alert state in private monitor-state.json under the project operation lock. Subsequent samples report opened, ongoing and recovered metric names. Changing threshold or project resets the baseline without declaring recovery. Invoke periodically from an approved local scheduler and retain JSON for trends. No external alert destination is configured. For a failed network probe, `diagnose` distinguishes Docker DNS, TCP, probe timeout and image errors and provides repair guidance. It starts the database. Use `preflight` for an unused target.

## Recovery

**31–33.** Supply two different trusted, locally built installation image IDs. Keep two consecutive loopback ports available. Run from the repository root.

```sh
python3 testing/gabriel_identity/release_recovery.py "$BEFORE" "$CANDIDATE" \
  --objects 256 --port 18581 --max-recovery-seconds 420 --max-rpo-seconds 420 --max-snapshot-age-seconds 420
```

The example generates 256 evidence objects of just over 96 KiB each across four cases. Scale from 1 through 1,024 objects. The rehearsal upgrades an isolated project, verifies every generated payload on the candidate and simulates rejection. A fresh project uses the prior image and the pre-upgrade backup. It checks wrong-image, wrong-key, truncation and occupied-target denials, old-cookie denial, fresh sign-in, every recovered payload and a subsequent backup. Only generated projects are removed. This is a bounded drill, not a test of the 32,768-object archive ceiling.

The example thresholds are test parameters. Select objectives with the service owner. The recovery timer runs from candidate shutdown initiation through renewed access and verification of all restored payloads, including the negative restore controls. The RPO window starts at acknowledgement of a generated case write immediately before backup and ends at simulated outage. The rehearsal verifies that case after recovery and confirms one deliberately generated post-backup case is absent. This measures the recovery point for generated case writes and requires synchronized controller and container clocks. Snapshot age is separately measured at restore verification. When the RPO limit is omitted the snapshot-age limit also applies to the RPO window. A missed configured threshold exits 2 after cleanup. Actual downtime and data loss in a live incident require separate evidence.

The installer also supports `--enforce-targets` alongside `--max-snapshot-minutes` for verification or restoration and `--max-restore-minutes` for restoration. The latter measures only the restore operation. With enforcement, exceeded or unavailable measurements return `target_missed` and exit 2. A completed restore is preserved for investigation. Gate further promotion on exit 0. Without enforcement these flags remain informational.
