# Gabriel engineering plan and verification record

This register tracks the 36 follow-up engineering tasks from the review of master at `2b38e1c`. The branch is `dev/gabriel-engineering-36`. The [68 product requirements](GABRIEL_IMPLEMENTATION_REVIEW.md) remain separate. A generated test proves only the stated behavior. No result here grants production access, signs a release, enables an external action or substitutes for independent evaluation.

[Controls and release verification](GABRIEL_PHASE_A.md) · [Browser and workbench](GABRIEL_PHASE_B.md) · [Specialist evaluation](GABRIEL_PHASE_C.md) · [Operations](GABRIEL_PHASE_D.md)

Each outcome links to its implementation or regression check.

| ID | Engineering outcome | Automated check |
|---|---|---|
| 1 | [Repair static build-input review](../../tooling/scripts/gabriel_release_review.py) | Reconcile the committed inventory for all three Dockerfiles |
| 2 | [Regression coverage for Docker inputs](../../testing/gabriel_runtime/test_release_inputs.py) | Accept the two reviewed script locations and reject unexpected paths, modes, stages and instructions |
| 3 | [Master CI](../../.github/workflows) | Run runtime, identity, ARM64, image security and browser checks for relevant changes |
| 4 | [Scheduled reporting identity](../../testing/gabriel_identity/test_report_grants_integration.py) | Expiry, revocation, tenant, role and scope checks without a persistent user session |
| 5 | [Batched evidence rotation](../../testing/gabriel_identity/test_evidence_keys_integration.py) | Recreate the service between bounded physical batches, recover a lost receipt and check holds, custody and retirement. Run the 4,097-object boundary variant. |
| 6 | [Verifiable report archives](../../testing/gabriel_identity/test_report_archive.py) | Detect modification, missing files and untrusted signatures |
| 7 | [Full invoice reconciliation](../../testing/gabriel_identity/test_model_budget_integration.py) | Compare both directions over a bounded period, including duplicate and unknown charges |
| 8 | [Historical key dependencies](../../testing/gabriel_identity/test_installer_provenance.py) | Identify backup dependencies before retirement, keep deletion unauthorized |
| 9 | [Sleep, network loss and wake](../../testing/gabriel_browser/activity_smoke.py) | Keep prior consent invalid after interruption |
| 10 | [Windows extension execution](../../testing/gabriel_browser/native_package.py) | Load the package in a native temporary profile and restart |
| 11 | [Workbench accessibility](../../testing/gabriel_acceptance/audit_workbench.py) | Compare rendered page states with workbench templates. Check names, tab order, focus after skip navigation, responsive widths and expanded controls. |
| 12 | [Concurrent browser sessions](../../testing/gabriel_acceptance/measure_workbench.py) | Verify isolation and selective revocation |
| 13 | [Layout change detection](../../testing/gabriel_identity/test_console_compatibility.py) | Detect material change and require renewed review |
| 14 | [Simulated console library](../../testing/gabriel_browser/console_layouts.py) | Render distinct generated consoles, test the extension queue and classifier and deny ambiguous or unknown navigation. |
| 15 | [Interrupted investigation guidance](../../testing/gabriel_identity/test_workbench_integration.py) | Provide safe, explicit recovery steps |
| 16 | [Browser performance](../../testing/gabriel_acceptance/measure_workbench.py) | Measure rendering and interactions |
| 17 | [Catalog behavior](../../testing/gabriel_identity/skill_scenarios.jsonl) | Positive and negative evidence for each of 260 skills |
| 18 | [Accuracy metrics](../../testing/gabriel_identity/specialist_benchmark.py) | Precision, recall and false positives on labelled samples |
| 19 | [Disagreements](../../testing/gabriel_identity/test_specialist_history.py) | Verify signed recorder and reviewer history, exact evidence references, reasons, stale resolutions and unauthorized changes. |
| 20 | [Citation validation](../../testing/gabriel_identity/test_specialist_benchmark.py) | Flag unsupported and misreferenced claims |
| 21 | [Regression comparison](../../testing/gabriel_identity/specialist_benchmark.py) | Compare model and configuration versions |
| 22 | [Provider failures](../../testing/gabriel_identity/test_model_worker_integration.py) | Simulate outage, throttling and fallback without external calls |
| 23 | [Replay](../../testing/gabriel_identity/test_model_history.py) | Replay signed specialist revisions and saved model bundles. Verify original outputs, configurations, reviews, predecessor and drift without live calls. |
| 24 | [Quality dashboard](../../testing/gabriel_identity/specialist_benchmark.py) | Summarize metrics, evidence quality and gaps |
| 25 | [Managed identity recovery](../../testing/gabriel_identity/test_operations_readiness_integration.py) | Exercise generated recovery and denial paths |
| 26 | [Organization settings](../../gabriel/identity/operations.py) | Track configuration and policy changes by version |
| 27 | [Disposition review](../../testing/gabriel_identity/test_operations_readiness_integration.py) | Read the retention floor, holds, pending purges and external-copy reports together. Keep unknown disposition visible. |
| 28 | [Multi-tenant load](../../testing/gabriel_identity/test_operations_readiness_integration.py) | Sustain concurrent isolated workloads |
| 29 | [Resource monitoring](../../tooling/scripts/gabriel_install.py) | Track database, disk and process resources |
| 30 | [Alerts](../../testing/gabriel_identity/test_installer_monitor.py) | Persist local open, ongoing and recovered incident states across restarts. Check project isolation and invalid files. |
| 31 | [Large recovery](../../testing/gabriel_identity/release_recovery.py) | Verify restored data and identity at scale |
| 32 | [Recovery objectives](../../testing/gabriel_identity/release_recovery.py) | Verify the retained marker and a deliberately lost write. Gate commit-to-outage RPO, recovery duration and snapshot age separately. |
| 33 | [Release compatibility](../../testing/gabriel_identity/release_recovery.py) | Exercise upgrade and rollback across images |
| 34 | [Installation repair](../../testing/gabriel_acceptance/test_installation_network.py) | Check five phase-specific repairs and the redacted fallback before reading credentials. |
| 35 | [Readiness dashboard](../../testing/gabriel_identity/test_candidate_export.py) | Reject altered, empty, duplicate, stale and placeholder reviews. Require the independently generated source pin. |
| 36 | [Release verification](../../gabriel/identity/review_provenance.py) | Bind the source inventory, requirements, lock, image, tests and recovery artifacts to both release signatures. |

## Initial development verification before the independent recheck

Application changes are at [5f1e5dc](https://github.com/emporiumtrading/gabriel/commit/5f1e5dc1ab5fb6fec07b120d877dc3e833fe2977). [75d69dc](https://github.com/emporiumtrading/gabriel/commit/75d69dc627f8047fb27c21df7320aa9aee0ac95e) makes source decoding explicit in the browser tests. [96e122d](https://github.com/emporiumtrading/gabriel/commit/96e122d7c103e845a5aafe6eed475ba426b81be7) removes the unused NIS module and its system dependencies from the production image. The isolated development runs covered 56 runtime tests, 2,032 identity unit tests and 359 tests in nine selected integration files on schema 66. All passed with zero skips. The suite counts below overlap these totals.

| Items | Observed evidence |
|---|---|
| 1–3 | [Runtime and foundation checks](https://github.com/emporiumtrading/gabriel/actions/runs/50635629516) passed. The source review read 68 requirements. Master push behavior still depends on a qualifying merge. |
| 4–8 | Passed the reporting grant (6), evidence key (25), archive (10), budget (27) and installer provenance (21) suites. The large retirement case exercises database records beyond the old limit. It does not rotate 4,097 physical files. |
| 9–16 | The [Linux browser and workbench jobs](https://github.com/emporiumtrading/gabriel/actions/runs/50635629499) passed. The Windows [packaged extension job](https://github.com/emporiumtrading/gabriel/actions/runs/50635629499/job/156244191431) passed after the encoding correction. Local Chrome and Brave measured 21 screens at three widths each, two isolated roles and 120 paced requests. Schema 66 passed 163 workbench tests. The console suite passed 13 tests. |
| 17–24 | The 265 specialist tests passed. All 260 positive and 260 negative cases matched the fixed outputs. Replaying the generated decisions reproduced the results. The worker integration suite passed 30 tests. Independent model accuracy remains unmeasured. |
| 25–28 | Four operations tests passed, covering generated identity recovery, configuration history, hold and copy reconciliation and four-organization isolation. The retention suite passed 41 tests. No live identity provider or external store was used. |
| 29–34 | Eight monitor tests passed. A generated 256-object upgrade from schema 65 to 66 and rollback verified every payload. Restore took 7.772 seconds, full recovery 47.094 seconds and snapshot age was 46.149 seconds. Both measured objectives met the 420-second lab limits. The controller storage warning at 97.66% requires operator attention. |
| 35–36 | Nine candidate export tests passed. Both [ARM64 and AMD64 image checks](https://github.com/emporiumtrading/gabriel/actions/runs/50635629538) passed after removing unused system libraries. The scan threshold was unchanged. With only a valid source inventory supplied, the offline dashboard passed one of seven checks and returned exit 2. A complete packet needs four component reports, verified artifacts and independent signatures. |

The branch is for review. Physical device behavior, assistive technology, live provider recovery, independent evaluation, production capacity, approved recovery limits and release sign-off remain outside these automated results.
