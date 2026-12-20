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
