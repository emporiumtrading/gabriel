# Private Docker test installation

This installs the existing defensive case workbench and encrypted evidence services for a local, operator-led test. It is not a complete production release or an autonomous SOC deployment. Production console adapters and model routes remain empty. Wazuh/DFIR-IRIS deployment and browser adapter acceptance are subsequent work; this command does not install those tools.

## Requirements and setup

Use a checked-out source revision, Python 3.9 or later on a POSIX host, Docker Engine/Desktop with Compose v2, and an operator-owned directory outside the source checkout. The controller uses POSIX ownership and file locking; native Windows execution is not supported by this increment. Linux x86/ARM CI coverage is recorded in the PR; macOS/Windows Docker Desktop and the 18 GB target host still require acceptance. Commands below use `$HOME/gabriel-private-test` as a new directory; do not put it inside Git or a shared/synced folder. Docker volumes retain database, encrypted evidence and private workbench session files. Do not run inherited offensive-stack installation commands.

```bash
python3 tooling/scripts/gabriel_install.py preflight "$HOME/gabriel-private-test"
python3 tooling/scripts/gabriel_install.py prepare "$HOME/gabriel-private-test"
python3 tooling/scripts/gabriel_install.py initialize "$HOME/gabriel-private-test" --organization 'My private lab' --username owner
python3 tooling/scripts/gabriel_install.py open "$HOME/gabriel-private-test"
```

`preflight` checks a proposed fresh path, loopback port, Docker, Compose and source or supplied image before setup. It exits with a nonzero status and a list of issues when a prerequisite fails. It does not create an installation, reserve a port, start containers or validate connectivity between services. Use the same `--port` and `--image` arguments for both commands.

`prepare` builds the defensive production image and binds the installation to that exact local image ID. For a controller-built image it requires a clean checked-out Git worktree before and after the build. It records `source_commit`, `source_tree_sha1`, whether the image was operator supplied, a SHA-256 digest of the generated image configuration, and any explicit provenance override. If Git cannot prove the build source, preparation refuses it; after reviewing that risk, `--allow-unverified-source` permits the build and records `uncommitted_source_accepted` or `unknown_source_accepted`. For an already checked image, pass `prepare --image sha256:<exact-local-image-id>`; verify its provenance first. The manifest then records `operator_supplied_image: true` and does not attribute that image to the current source. Nothing reads a developer provider key. No image is pulled by an unqualified mutable application tag. PostgreSQL uses an exact `postgres:16-alpine` registry digest; independent release scanning and acceptance remain required.

`initialize` prompts privately for an owner password of at least 16 characters and stores only its Argon2 hash in PostgreSQL. Enrollment is single-use and refuses an existing organization; uncertain enrollment state is left for operator inspection. There is no default owner password. `open` asks for the same password, shows a startup message, revokes the previous workbench's authority, copies the short-lived access ticket to the clipboard when a supported utility is available, and opens the displayed `https://localhost:8444/claim` in your browser. The claim page tries to fill the ticket from the clipboard; if browser permission blocks this, select **Paste ticket**, then **Connect**. The ticket is a secret: do not place it in a URL, logs, screenshots or tickets. A rejected ticket page explains that the ticket may be mistyped or expired; rerun `open` for a fresh ticket. The claim expires after 60 seconds. The browser session lasts for the life of that workbench process and uses a browser-session cookie; disconnecting, running `open` again or restarting the workbench container revokes access. Closing the browser normally discards that cookie, but Gabriel cannot prove browser closure; use Disconnect when certainty is required. After 128 session directories, operator cleanup/review is required rather than unbounded enrollment storage.

## Diagnose installation networking

```bash
python3 tooling/scripts/gabriel_install.py diagnose "$HOME/gabriel-private-test"
```

This command starts or waits for the existing installation's database, then checks fixed `identity-db:5432` from a temporary private container. The probe runs as UID 10001 with a read-only filesystem, no capabilities, no credentials, no evidence mounts and no published ports. It sends no database login or SQL. Its Docker invocation has a 30-second deadline; timeout cleanup targets only that probe. It leaves the database available for inspection. Use `status` when you only want existing service state.

Initialization performs this check before prompting for the owner password. Open, rebuild migration and fresh restore also require it before their database operation. A failure reports `installation_network_check_failed` with `database_dns`, `database_tcp`, `probe_timeout`, `probe_execution` or `invalid_probe_result`. A passing check proves reachability at that instant; authentication, migrations, TLS, browser pairing and production acceptance still require their own checks. The additional check does not gate Stop.

If the database is healthy but `database_tcp` fails, inspect the Docker host's private bridge and firewall backend consistency. A hosted Codespaces trial on Docker 29/Compose 5 had DNS success and a healthy database but peer TCP timeouts; its legacy forwarding drop counter increased during the failed connection while current Docker bridge rules used the other backend. The image passed 10 offline acceptance and 49 runtime checks, including all 80 inherited-tool denials. The full installation did not pass there, and the disposable trial was removed. This evidence does not establish a supported Codespaces deployment.

Retain the current installation and original keys while diagnosing. Do not reinitialize over it, disable the firewall, remove `internal: true`, publish PostgreSQL, use host networking or grant privileged containers to make a check pass. Align the Docker host's supported firewall configuration or use a correctly configured Docker Engine/Desktop host. The installer does not automatically change host firewall rules.

For a read-only browser connection, open a case and choose **Connect a browser tab**. Follow the [case connection guide](README.GABRIEL_BROWSER_CLIENT.md#connect-one-tab-from-a-case) to download the matching extension, install it, pair a selected page and inspect the capture receipt. The browser must trust this installation’s local certificate. Connection alone does not establish console compatibility.

The workbench still does not start the standalone gateway on port 8443. That gateway is separate and documented for advanced operator-managed flows. A hosted preview does not prove native extension pairing or certificate trust. Actual Mac/Windows/browser UAT, independent model evaluation and operational/security acceptance remain release requirements.

Trust only this installation's active browser CA in a dedicated local browser profile using the browser/OS certificate settings. Before renewal this is `tls/ca.pem`; after renewal it is the CA in the generation named by `web-tls.json`. Do not disable certificate checks or globally trust an unknown CA. Each local CA's signing key is discarded and its server certificate lasts 30 days. Rotate it with `python3 tooling/scripts/gabriel_install.py renew-web-tls "$HOME/gabriel-private-test"` before expiry. Rotation stops the workbench, publishes an immutable generation, requires a fresh `open` and login, and requires the browser profile to trust the new CA; the retired CA is no longer trusted by the server. Managed public hosting is not implemented. The HTTPS port is published only on IPv4 loopback; PostgreSQL has no published port. The app runs as UID 10001, with read-only root filesystem, dropped capabilities and separate mounts from the migration owner's database credential.

The application and database stay on internal Docker networks with no admitted model/provider egress by default. The explicit `--ai-egress` open option attaches the workbench only to an internal proxy network, while a separate fixed-host CONNECT proxy is the sole service with outbound access. That proxy accepts only `openrouter.ai:443` and `api.deepinfra.com:443`, with four workers, a 45-second tunnel deadline and 16 MiB per tunnel; provider TLS remains end-to-end and is validated by the workbench. A separate unprivileged entry container has no secrets or data volumes and forwards opaque TLS only to the fixed workbench service. Its only published listener is IPv4 loopback. It has a normal bridge attachment for Docker port publication; it never terminates TLS, accepts a caller-selected destination or grants application egress. Forwarding allows four connections, a 240-second forwarding window and 4 MiB per connection; individual socket I/O has a three-second timeout and may finish after that window. The UI can store customer keys in its encrypted vault, but live OpenRouter funding checks, DeepInfra account metadata checks and inference require separately reviewed egress/route admission. NVIDIA entitlement validation remains pending. Adding credentials does not activate any model or real-console adapter.

PostgreSQL runs as the image's unprivileged postgres user with a read-only root filesystem, no capabilities and no new privileges. It requires TLS 1.2 or newer and SCRAM authentication on TCP. The operator and workbench verify the `identity-db` hostname against a separate installation database CA. Its 90-day certificate can be rotated with `python3 tooling/scripts/gabriel_install.py renew-database-tls "$HOME/gabriel-private-test"`. Rotation stops the workbench and database. Run `open` to reconnect and create a fresh login. The browser continues to use its existing trust anchor. For an installation created before database TLS support, use `rebuild` with a fresh backup destination to install the database certificate and retain the database, evidence, and provider keyring.

Hermes and the investigation-tool service require certificate-verified TLS plus distinct installation-scoped service certificates and bearer tokens; one service's credential cannot authenticate to the other. Their 30-day certificates and tokens are rotated together with `python3 tooling/scripts/gabriel_install.py renew-toolbus-tls "$HOME/gabriel-private-test"`. Rotation publishes a new immutable generation, stops the affected services, and requires a fresh `open` command and login. Previous generations remain available for operator inspection until the bounded history limit requires review. Installations carrying the former shared-credential layout must run this rotation before `open`.

```bash
python3 tooling/scripts/gabriel_install.py status "$HOME/gabriel-private-test"
python3 tooling/scripts/gabriel_install.py stop "$HOME/gabriel-private-test"
```

`status` reports Docker service state, not detection effectiveness or release acceptance. The healthcheck verifies trusted HTTPS rejects unauthenticated case access and that the saved operator identity remains valid; it does not claim a browser has connected. `stop` closes the interface, revokes the saved session and stops PostgreSQL; it retains volumes. Reopen with `open`. Unexpected process/database restarts require a fresh `open` if the single-use startup guard rejects reuse. Commands serialize with a nonblocking local operator lock. Partial failures retain state, refuse silent credential replacement and need inspection before retrying initialization/restoration.

## Quiesced backup and fresh-target restore

```bash
python3 tooling/scripts/gabriel_install.py backup "$HOME/gabriel-private-test" --backup "$HOME/gabriel-test-backup"
python3 tooling/scripts/gabriel_install.py prepare "$HOME/gabriel-restored-test" --port 8445 --image sha256:<same-image-id>
python3 tooling/scripts/gabriel_install.py verify-backup "$HOME/gabriel-restored-test" --backup "$HOME/gabriel-test-backup" --keys-from "$HOME/gabriel-private-test" --max-snapshot-minutes 15
python3 tooling/scripts/gabriel_install.py restore "$HOME/gabriel-restored-test" --backup "$HOME/gabriel-test-backup" --keys-from "$HOME/gabriel-private-test" --max-restore-minutes 240
python3 tooling/scripts/gabriel_install.py open "$HOME/gabriel-restored-test"
```

Backup stops the workbench and revokes its session before taking a snapshot of PostgreSQL and encrypted objects. Version 3 authenticates the snapshot time, image, explicit build provenance, identity, file hashes and key fingerprints with an HMAC derived from the evidence key; legacy version 2 backups authenticate the older source/image claim for legacy installations. Keep both original keyrings separate from the sensitive backup and protect each independently. Someone with the evidence key could forge the manifest. No external writer is enabled. Any future writer must also stop before a snapshot.

Run `verify-backup` against the prepared matching installation to check the manifest, keys, dump and archive before restoring. Restore repeats these checks. The example compares snapshot age with 15 minutes and local restore time with 240 minutes. Choose targets approved for your installation. These comparisons report timing only. They omit service recovery and sign-in.

For an unsigned version 1 manifest, both commands require `--legacy-manifest-sha256` with the SHA-256 of `backup.json` retained independently from a trusted copy at backup time. A hash calculated from an untrusted backup cannot establish its origin. Matching source and image requirements still apply. A legacy snapshot has no authenticated age.

Restore requires a new prepared project with no existing containers or volumes, the identical image and image-configuration digest, compatible build provenance (or the identical legacy source/image for a legacy installation), matching original evidence/provider keyrings and verified backup files. A backup retains the original build's exact provenance for review. Restore refuses conflicting non-empty source commit/tree claims and a different image-configuration digest. An unknown or operator-supplied target provenance is not treated as proof, but it does not block use of the identical verified image. Preparing the restore target with `--image` records that target as operator supplied; this does not rewrite the backup's provenance or falsely attribute the image to source. It replaces only that new target's unused generated evidence/provider keys. It never overwrites an existing database or evidence volume. Database secrets and TLS remain new. Stored migrations are checked against the exact source; the owner is verified and a fresh login is required. Object archives reject traversal, links, unknown names, duplicate members and invalid sizes before publishing any objects. The controller streams each checked input through a private temporary file before sending it to Docker. Allow temporary disk space for the larger of the database dump and compressed evidence archive. The operator stages the encrypted objects on the fresh evidence volume and checks the full gzip trailer before publication. Limits are 2 GiB per input, 2 GiB of expanded object bodies and 32,768 encrypted objects of 29 to 131,100 bytes each. A limit is a refusal boundary. Verify actual throughput and recovery time with a representative installation. A failed restore target remains isolated for inspection; do not promote it.

A successful restore records a system audit event. Prior sessions, worker grants, active tasks and browser leases cannot resume. The original cases, custody, holds, decisions and cost history remain. Previously approved memory stays in history and needs a new proposal and review before reuse. Start a new investigation run to resume work. This avoids treating an old snapshot as current authorization. Check current account membership, legal holds and subsequent dispositions before allowing restored data back into use.

### Check a backup against the current policy

With the original installation's database running and the original keys plus matching image/provenance still in place, run this command for each version 2 or version 3 backup in your custody.

```bash
python3 tooling/scripts/gabriel_install.py assess-backup "$HOME/gabriel-private-test" --backup "$HOME/gabriel-test-backup"
```

The command matches encrypted object identifiers against the installation's current records. It reports unknown or unavailable objects, holds, the longest applicable retention setting, pending or completed removals from the primary store, and later memory invalidations and resets. It records an audit ID. Counts can overlap. A missing policy yields no floor and needs human review. A previous deletion, unknown record or newer hold requires reconciliation before reuse. A zero count cannot prove disposal elsewhere. The command never deletes a backup, releases a hold or authorizes disposal. Separately protect and reconcile database-only records, exports, replicas and off-site copies.

### Roll back safely

Keep the previous exact source, locally verified image ID and pre-upgrade backup together with the [independent release review](GABRIEL_OFFLINE_PROVENANCE.md). Keep the corresponding keyrings separately. If a rebuild fails, isolate the upgraded installation and preserve its volumes. Use the matching previous checkout and image with a new target directory, port and database. Run the verification and restore steps above. Confirm sign-in, evidence custody and holds, reconcile decisions since the snapshot and obtain release approval before switching users. Never run an older schema against a newer live database.

Back up original keys separately before any host loss. Losing encryption keys makes corresponding evidence/vault contents unrecoverable. This restore command remains a same-source rehearsal. The explicit rebuild workflow below supports a backed-up forward migration; database downgrade, signed release rollback, measured RPO/RTO and disaster-recovery acceptance remain separate. All remain release gates, together with security scans, real-console integration, model qualification, load testing and human UAT.

## Rebuild an existing installation

Use the updated source and the original installation directory. Do not run `prepare` or `initialize` over it.

```bash
python3 tooling/scripts/gabriel_install.py rebuild "$HOME/gabriel-private-test" --backup "$HOME/gabriel-before-ai-rebuild"
python3 tooling/scripts/gabriel_install.py open "$HOME/gabriel-private-test"
```

The backup destination must be new. Rebuild builds and inspects the candidate image with the same clean-source or explicit-override rules as `prepare`, checks its browser AI module/readiness, stops the interface and revokes the old session, takes a database/evidence backup, records the old and new image plus explicit build provenance, atomically selects the new image, applies forward migrations, and verifies the original owner identity and evidence/provider key fingerprints. An operator-supplied `--image` is recorded as operator supplied rather than attributed to the checkout. The Compose project, volumes and keyrings are retained. Opening afterward requires the existing owner password and a fresh claim.

Failure leaves the interface stopped and retains the backup and rebuild intent for inspection. It does not attempt an automatic database downgrade or silently initialize a new account. Rebuild history is bounded to 32 records before operator review. Schema 28-to-29 upgrade, old-cookie rejection and retained encrypted evidence are exercised in generated x86/ARM Docker journeys; this does not establish native Mac execution.

Rebuilding includes the AI application bridge, but does not qualify a model, enable provider egress in the private workbench or start a browser gateway. Read the [AI phase guide](GABRIEL_BROWSER_AI_DETECTION.md) before activation.


## Optional OIDC sign-in setup

OIDC sign-in is opt-in. The default stays local accounts. Configure the issuer and MFA claim policy offline; this step does not contact the identity provider or prove its claims. Obtain the issuer, client ID, allowed HTTPS endpoint origins and the organization's accepted MFA `amr`/`acr` values from the IdP administrator. Do not include a client secret: the current flow uses a public client with PKCE.

Create a JSON file outside the repository, owned by your account and readable only by you (`chmod 600 oidc-settings.json`):

```json
{
  "schema_version": 1,
  "issuer": "https://login.example.com/tenant",
  "client_id": "gabriel-private-workbench",
  "redirect_uri": "https://localhost:8444/oidc/callback",
  "allowed_endpoint_origins": [
    "https://login.example.com",
    "https://localhost:8444"
  ],
  "allowed_mfa_amr": ["mfa"],
  "allowed_mfa_acr": ["urn:example:loa:2"],
  "max_auth_age_seconds": 600
}
```

For a different install port, set the callback to `https://localhost:<port>/oidc/callback`. Then configure and check it through the local installer:

```bash
chmod 600 /path/to/oidc-settings.json
python3 tooling/scripts/gabriel_install.py configure-oidc "$HOME/gabriel-private-test" --settings-file /path/to/oidc-settings.json
python3 tooling/scripts/gabriel_install.py open "$HOME/gabriel-private-test" --oidc-setup
```

While `--oidc-setup` is enabled, local sign-in remains available so the owner can provision team accounts and link each account to its stable IdP issuer and subject in **Team members**. After linking, start OIDC-only sign-in:

```bash
python3 tooling/scripts/gabriel_install.py open "$HOME/gabriel-private-test" --identity-mode oidc
```

OIDC mode denies local-password workbench sign-in. Returning to local sign-in requires reopening with `--identity-mode local`. The configuration command validates shape, MFA policy and callback locally, stores the settings in the private installation volume, and makes zero network requests. The ordinary database/evidence backup does not contain this local configuration; after a fresh restore, keep the original private JSON and run `configure-oidc` again before opening OIDC mode. Live discovery, authorized redirect registration, actual IdP MFA claims, owner recovery and organization acceptance remain separate validation tasks.

## Member accounts and specialist AI connectivity

Owners/admins create analyst accounts through **Team members**. Open a named member's workbench using `open --username ANALYST_USERNAME`; the member's password is prompted. Member accounts have independent local workbench sessions with their own CSRF state and logout. Owners/admins can reset analyst/viewer passwords; resetting a password revokes that member’s old sessions. `open --username ANALYST_USERNAME --ai-egress` explicitly uses the provider-connectivity overlay: the workbench has no direct outbound network and can reach only the fixed CONNECT proxy for the two reviewed provider hosts. The database stays private, and ordinary open remains private. This is separate from model qualification: the exact role configuration must still be admitted before inference. See [specialist agents](GABRIEL_SPECIALIST_AGENTS.md) for personal key setup and activation limits.


## Automated install readiness check

A generated-data readiness check proves a fresh private install can complete a first simulated trial. It builds from the checked-out source, runs `preflight`, `prepare`, `initialize` and `open` in a new temporary directory, then checks the running install. It uses no real telemetry, credentials or external AI providers. Passwords and tickets stay in private files and are redacted from the report.

```bash
python3 tooling/scripts/gabriel_install_readiness.py
```

The check fails if any of these are missing or differ:

1. The packaged specialist ranking artifact `gabriel/identity/evidence_centroids.json` inside the running workbench, compared by SHA-256 with [the approved model record](../../gabriel/security/approved-models.json).
2. The packaged production routing classifier `gabriel/identity/candidate87.json` inside the running workbench, compared by SHA-256 with the same record. The classroom copy `testing/gabriel_browser/candidate87.json` must keep the same bytes. Startup and the readiness check fail closed if the packaged file is missing or the hash differs. The production loader accepts artifacts up to 8 MiB because `candidate87.json` is 1,210,876 bytes and a 1 MiB cap cannot hold it.
3. One generated investigation case: toolkit inspection, centroid ranking, packaged-model routing, reviewed case memory, and organization routing preferences across the 13 specialist roles.
4. A quiesced backup restored into a second fresh install. Evidence and provider key fingerprints must match, reviewed memory history must still be present, restore must retire live retrieval until a new review, and both packaged model hashes must still match. Restore must not swap the production routing model.

Linux CI runs this check on x86_64 and ARM64. Native Mac Docker Desktop remains an owner-operated acceptance step. The report records `production_admitted: false`. A successful standalone run prints a retained `readiness.json` path outside the disposable installation directories. Set `GABRIEL_READINESS_REPORT` to choose that directory.

The packaged classifier is the current production pointer `candidate87`. Full Apple-encoder scoring of that model remains a Mac classroom step; the Linux install loads the packaged weights and uses their lexical features for routing. PR #225 is not merged into this base. Once that continuous-learning loop lands, `LearningLoop` should seed `production` from `gabriel.identity.routing_model.production_pointer()` instead of `baseline`, so later promotions and rollbacks operate on this packaged model.

Reviewed Alpine package pins live in [alpine-pins.json](../../gabriel/security/alpine-pins.json). `python3 tooling/scripts/gabriel_alpine_pins.py` fails closed when a Dockerfile pin drifts from that record.

## Required Hermes supervisor

Hermes is a required private dependency when opening the workbench. `open` builds its separately pinned upstream image; allow additional download space and a 2 GiB service memory limit. It receives no model keys, database credentials, evidence mounts or outbound network. Its own model configuration and the specialist configurations remain pending production qualification. See [Hermes setup, preflight, model access and limits](GABRIEL_HERMES.md). Local tools remain usable while AI admission is pending.
