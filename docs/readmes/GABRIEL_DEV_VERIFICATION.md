# Gabriel development verification

The integrated workbench reached master through [PR #193](https://github.com/emporiumtrading/gabriel/pull/193) at `ddbac7a9`. The rows below distinguish development checks from operator acceptance. Each test reference is relative to `testing/gabriel_identity/` unless otherwise stated. The [implementation register](GABRIEL_IMPLEMENTATION_REVIEW.md) remains the source for all 68 requirement references.

## Development checklist

| # | Area | Evidence to run or inspect | What remains |
|---|---|---|---|
| 1 | Installation | `gabriel_install.py preflight` checks the target, loopback port, Docker, Compose and Git or local image. | Resolve any reported prerequisites before prepare. |
| 2 | Upgrade | `testing/gabriel_browser_ai/rebuild_journey.py` exercises generated schema 28 to 65 and rejects the previous cookie. | Rehearse the actual proposed release against a representative backup. |
| 3 | Pairing | `test_browser_gateway_integration.py` and `test_browser_sessions_integration.py` | Measure first-use success on supported browser builds against the 95% target. |
| 4 | Interruptions | `test_browser_monitoring_integration.py` and the offline activity smoke test | Check native extension sleep, revocation, reconnect and restart. |
| 5 | Accessibility | The activity smoke test uses Tab and Space and checks focus and the status region. | Record VoiceOver announcements, contrast and responsive layout on the full UI. |
| 6 | Specialist status | `test_workbench_integration.py` checks status scope. Activity polls every three seconds when enabled and visible, aborts on hide, and pauses on inconsistent status. | Measure end-to-end freshness under load against five seconds. |
| 7 | Catalog | `test_skill_catalog.py` checks 260 assignments and invalid digest rejection. | Verify analyst-quality results separately. |
| 8 | Evaluation | `test_model_evaluation.py`, `test_hermes_qualification.py` and `test_specialist_agents_integration.py` | Independently qualify exact routes and skills on rights-cleared held-out evidence. |
| 9 | Console simulation | `test_console_orientation.py` includes generated layout transitions. | Run approved version-specific vendor journeys. |
| 10 | Layout drift | Ambiguous, empty, unfamiliar and changed headings grant no navigation. See `test_console_compatibility.py`. | Validate actual layout changes and rollback with adapter owners. |
| 11 | Cross-case analysis | `test_case_graph_integration.py`, `test_analyst_views_integration.py` | Review false matches against representative analyst examples. |
| 12 | Assignment | `test_case_workflow_integration.py` and review inbox tests | Define staffed escalation coverage. External paging remains separate. |
| 13 | Organization reports | Workbench tests cover time windows, owner scope and role denials. | Agree reporting periods and sign off with organization owners. |
| 14 | Export | `test_reports_integration.py` and retention tests cover viewer access, revocation and unresolved exports. | Review external copies and decide immutable snapshot policy. |
| 15 | Retention | `test_retention_integration.py` includes competing holds, failed receipts and purge denial. | Confirm actual retention periods and off-system copy handling. |
| 16 | Sessions | Workbench tests check separate team sessions, revocation and target-specific password resets. | Establish production concurrency and revocation targets. |
| 17 | Sign-in | Signed synthetic callbacks test MFA acceptance, denial, claim minimization and one-use state. | Managed owner recovery and live provider validation remain open. |
| 18 | Spend | `test_model_budget_integration.py` covers concurrent claims, UTC boundaries and accounting. | Reconcile with actual provider bills under separate authorization. |
| 19 | Performance | The loopback measurement below reports response-time percentiles and a resource snapshot. | Measure browser rendering, pairing, sustained resource peaks and concurrency. |
| 20 | Recovery | `installation_journey.rehearsal_large_archive` checks generated restored bytes and permissions. | Conduct a signed release rollback and load-based disaster recovery drill. |
| 21 | Provenance | `test_installer_provenance.py`, `test_checkpoints.py`, [offline provenance](GABRIEL_OFFLINE_PROVENANCE.md) | Verify independent signatures on the selected release artifacts. |
| 22 | Platform coverage | Offline activity fixture can run on Chrome and Brave using a supplied executable. | Windows, guest VM and consumer extension acceptance remain open. |
| 23 | Documentation | [Installation](GABRIEL_TEST_INSTALLATION.md) and [sign-in](GABRIEL_PRODUCTION_SIGN_IN_ACCEPTANCE.md) | Keep evidence tied to the exact release revision. |
| 24 | Development review | Generate the offline report below. Local, limited and deferred describe scope. | Release approval is a separate decision. |

## Repeatable checks

Run from the repository root. Use dedicated generated data and an unused directory outside the checkout. No provider keys or external accounts are needed. The browser test requires Python Playwright and installed Chromium-based browsers. Its fixture uses the actual activity script against simulated responses in a temporary profile.

```sh
python3 testing/gabriel_browser/activity_smoke.py "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"
python3 testing/gabriel_browser/activity_smoke.py "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser"
```

Use the exact local image ID of the reviewed production build. The timing lab starts an isolated Docker installation and removes its own containers and volumes on exit. Its private directory contains generated keys and must stay outside version control. The test measures 20 samples per route over HTTPS, excluding warm-up and pacing. It exercises a single generated user without live model traffic.

```sh
python3 testing/gabriel_acceptance/measure_workbench.py "$HOME/gabriel-timing-lab" "$IMAGE_ID"
```

Generate a self-contained HTML report from a committed revision. Optional reports must come from strict per-file Docker runs of the isolated test runner. Omit both report flags to review the source register alone. The output path must be new. Use the actual checked revision when comparing results. The runner reports contain no signed link to a source tree.

```sh
python3 tooling/scripts/gabriel_readiness.py "$HOME/gabriel-review.html" --ref HEAD \
  --report "$UNIT_REPORT" --report "$INTEGRATION_REPORT"
```

## Follow-up development checks

All simulations use generated inputs. A passing check describes the tested path only.

| Items | Implementation and evidence | Remaining limit |
|---|---|---|
| 1–2. Pairing and restart | The packaged browser lab records time to confirmed case pairing and time from graceful or abrupt shutdown to explicit lease revocation. It checks for lost selection and consent. | The packaged browser workflow runs on relevant readiness branch pushes. Measure human first-use success separately and test native sleep. A process exit cannot revoke a server lease by itself. |
| 3–5. Activity, accessibility and load | The offline activity smoke test exercises 32 runs with 13 specialist cells each, 20 updates per width at 390 and 1280 pixels. It checks focus, accessible status, button text contrast at both gradient stops, overflow, interrupted requests and stale responses. | Two animation frames measure local update latency only. The workbench exercise below covers additional pages and concurrent HTTPS requests. Assistive technology and multi-user load remain separate. |
| 6. Setup | Preflight gives a next action and available parent filesystem bytes when readable. | Docker storage is separate. No disk threshold is imposed. |
| 7–9. Skills and disagreements | The catalog tests check malformed and valid partial packets for 260 skills. The memory review preserves original fact positions. The collaboration view groups specialists by assessment and urgency and flags missing support, contradictions and visibility gaps. | Partial inputs test abstention and safe output. They cannot establish accuracy. Analysts reconcile the cited records. |
| 10–12. Console changes and correlation | Generated heading changes and reorderings retain review boundaries. Timeline tests cover independent cases, fact types, repackaged inputs and the 900-second boundary. | Measure false positives with independently labelled data. |
| 13–14. Sessions and recovery | Four parallel logins and selective revocations exercise isolation. A simulated directory subject replacement requires explicit relinking and keeps old sessions invalid. | This exercises the identity mapping layer. Verify the actual managed directory and recovery process separately. |
| 15–17. Reports and retention | The archive tool below accepts audited organization reports. Counts expose pending exports, completed exports without disposition, pending purges and those blocked by holds. | A count cannot establish deletion. Investigate each pending item through the existing approval and reconciliation process. |
| 18. Billing | The budget CLI compares submitted receipt lines against operator-reported settlements in the authenticated organization. | No provider fetch, full invoice completeness check or budget adjustment. |
| 19. Release recovery | Run the command below with two distinct local image IDs. The rehearsal rebuilds generated data, simulates release rejection, restores the previous image into a fresh project, verifies the owner and encrypted evidence, and rejects the old cookie. It also rejects mismatched images, wrong keys, truncated database and evidence archives and occupied targets, then verifies a subsequent backup. | This exercises local recovery. No automatic production rollback or downgrade of a migrated database. |
| 20. Windows packaging | Run the portable package check below. It checks exact bytes, ZIP metadata, repeatability and overwrite refusal. | The Windows CI job checks extension packaging only. Native installation acceptance remains separate. |

```sh
python3 testing/gabriel_identity/release_recovery.py "$PREVIOUS_IMAGE_ID" "$CANDIDATE_IMAGE_ID"
python3 testing/gabriel_browser/check_package.py
```

### Sustained requests and accessibility

The following exercise runs on a new disposable Docker installation. Supply the production image ID, paths to installed Chrome and Brave executables, and a new directory. The optional browser checks use the Python Playwright package. The lab generates one owner and one case. It never signs into external accounts.

```sh
python3 testing/gabriel_acceptance/measure_workbench.py "$NEW_DIRECTORY" "$IMAGE_ID" \
  --samples 40 --concurrency 3 --browser "$CHROME" --browser "$BRAVE"
```

The runner rotates six routes in paced batches under the shared rate limit. The 240 measured requests exclude setup and browser checks. Each request opens a new verified loopback TLS connection using the same generated session. The report records p50, p95 and maximum response time per route. This is a sustained single-session exercise. It does not measure maximum throughput.

The browser receives generated HTML offline. The cases, operations, chat, pairing and activity pages are checked at 390, 768 and 1280 pixels. The runner checks control names in the browser accessibility tree before and after expanding disclosures, as well as duplicate IDs, headings, viewport overflow and keyboard skip navigation. Only route names, widths and failing check identifiers enter the browser report. The output directory also contains generated installation keys and must stay private.

### Labelled specialist checks

`test_labelled_specialists.py` runs 13 examples and 13 corresponding controls through all 13 local specialists. The 338 combinations check urgency, routing, abstention, evidence references and whether an explanation requires urgent review. A forensic artifact with a custody gap belongs to both evidence and artifact reviewers. A benign explanation may be proposed without escalating urgency. Synthetic labels check these rules and cannot establish field accuracy or provider model quality.

### Organization reports

In the configured identity operator environment, use an owner or administrator session. Supported lookback windows are 1, 7, 30 and 90 days. The archive also accepts the JSON download from the operations page. Give each organization a separate, trusted private directory on a POSIX filesystem supporting hard links.

```sh
mkdir -m 700 "$ARCHIVE"
python3 -m gabriel.identity.case_cli organization-report --token-file "$SESSION_FILE" --days 7 |
  python3 tooling/scripts/gabriel_report_archive.py "$ARCHIVE" --cadence weekly --template summary
```

The production image also contains a scheduler command. An authorized scheduler can invoke it hourly in an operator environment with the application DSN secret, a [revocable reporting grant](GABRIEL_PHASE_A.md#4-scheduled-reports) or valid administrator session file and a dedicated writable archive mount. The command runs once per invocation. No timer or persistent credential is installed.

```sh
python3 -m gabriel.identity.report_archive "$ARCHIVE" --scheduled \
  --token-file "$SESSION_FILE" --days 7 --utc-hour 8 --cadence weekly --template summary
```

This example becomes due at 08:00 UTC Monday. Daily schedules use each day and monthly schedules use the first day. A missed tick catches up within the same period. The command locks the private directory, checks whether a file is already present and requests a fresh audited report only when needed. Concurrent invocations produce one file. A failed request leaves the slot available for a retry. The responses are `not_due`, `published` and `occupied`. An occupied slot does not establish integrity. A failed command exits nonzero. Never reuse the same directory for multiple organizations.

Choose daily, weekly (ISO week) or monthly UTC periods independently of the lookback window. A summary JSON includes period activity and current review counts. A review CSV contains current review counts and provenance. A report must be from the current period. The tool publishes a read-only file once per period, window and template and refuses existing names. Save the returned SHA-256 separately and check it before use. A matching source checksum alone cannot authenticate a report. The filesystem owner can still remove or change files.

### Invoice comparison

For two-way reconciliation use [period mode](GABRIEL_PHASE_A.md#58-custody-reconciliation-and-retirement). The following limits apply to individual line checks without a period.

Run the following command in the configured operator environment with a private JSON file containing an array of 1–1,000 lines up to 256 KiB. Each line must contain exactly a reservation UUID in `reservation_id`, a lowercase SHA-256 hex `receipt_digest` and integer `actual_microusd` from 0 through 100,000,000. Duplicate IDs or receipts are rejected. Differences use one-based line numbers. A missing or unsettled line may also be outside this organization.

```sh
python3 -m gabriel.identity.budget_cli --token-file "$SESSION_FILE" compare-invoice < "$INVOICE_FILE"
```

### Packaged browser baseline

[Readiness run 50570670620](https://github.com/emporiumtrading/gabriel/actions/runs/50570670620) passed both jobs at `7b7e0fc`. Chrome for Testing and Brave exercised generated pairing, consent, shutdown, abrupt exit, re-selection and lease revocation. Windows and macOS produced the same SHA-256 for extension 0.4.1, `cd73034c40cd3fe90c81b925f565ed765523001b5c69635cf76f0a5d7562a9f0`. These checks do not measure human first-use success.
