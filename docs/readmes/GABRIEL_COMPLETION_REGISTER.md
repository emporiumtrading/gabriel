# Gabriel: What is done, what is missing, and how to prove it

**Baseline:** December 6, 2026, default branch `372769608de39b19c29c513b469bf646b0804030`. This is a release checklist, not a declaration of production readiness. **Built** means code exists; **verified** names the environment and result; **accepted** requires the exact release build and its named reviewers.

## Current integrated review

[PR #193](https://github.com/emporiumtrading/gabriel/pull/193) promoted the integration to master. See the [24 development checks](GABRIEL_DEV_VERIFICATION.md) for repeatable verification and remaining acceptance work.

[PR #192](https://github.com/emporiumtrading/gabriel/pull/192) combines the engineering changes. Use the [current status](GABRIEL_REQUIREMENT_STATUS.md) and [68-row register](GABRIEL_IMPLEMENTATION_REVIEW.md) before consulting this historical checklist. The candidate includes automatic local reminders, timed reviewer escalation, source-linked event timelines, approved snapshot filters, interruption recovery in extension 0.4.1, retention previews and streamed fresh-target restore. The database upgrade preserves schema 60, adds review windows in 61 and recognizes the new extension in 62.

The separate acceptance inventory covers Windows and native Mac validation, signed review evidence, approved console adapters, representative operating workloads, independently qualified models and authority to release. External response remains outside this phase. Historical limitations and PR numbers below describe their own revisions.

## Historical Workbench completion list

| Priority / PRD | What Gabriel still needs to do | Starting point and proof of completion |
| --- | --- | --- |
| P0 · WB-001/002 | Connect a tab to a case without terminal commands or a file handoff between systems. | The workbench serves a matching browser extension with a checksum. The user installs it, chooses a tab and approves sharing through a short-lived case code. Native desktop user acceptance remains separate. |
| P0 · WB-003/004/005 | Scope sharing, require consent, and keep captured material in the right case. | Implementation now includes case/tab leases, explicit read-only preview consent, and separate schema-v50 AI-sharing grants scoped to case, source evidence, selected leases and model/provider/key route. Grant and Stop withdrawal are audited, with integration assertions for denial, persistence and withdrawal. Remaining code work: bind exact selected model/provider/key eligibility to the pre-capture briefing and complete state/recovery coverage. Supported-browser interruption, binding and cross-case acceptance remains separate; exact-head CI is pending. |
| P0 · WB-006/007 | Show real specialist activity and link runs, evidence, chat, and reports. | Chat and activity address the same persisted run, including older runs. Both show links to the input, specialist answers and report when saved. Review the operator experience for interrupted runs and partial results. |
| P0 · WB-008 | Make Pause, Resume and Stop predictable, even if a capture is in progress. | Packaged integrated Chrome and Brave lab now asserts Pause clears preview and consent; Resume requires a fresh preview and explicit approval before the first receipt; Stop preserves that receipt and revokes future access. The [packaged Chrome and Brave check](https://github.com/emporiumtrading/gabriel/actions/runs/47709189909) passed on PR #153. A focused HTTPS regression discards a committed response body and verifies that the workbench offers a saved receipt without another upload; this is a recovery drill, not evidence of real network interruption. All five path-triggered checks on PR #155 passed, including the [HTTPS test](https://github.com/emporiumtrading/gabriel/actions/runs/47733440868). A second HTTPS fixture stages an incomplete authenticated upload over a real loopback TLS socket, issues Stop concurrently, disconnects the socket, and requires new pairing consent; all five path-triggered workflows passed on [PR #164](https://github.com/emporiumtrading/gabriel/pull/164), including [database identity and evidence export](https://github.com/emporiumtrading/gabriel/actions/runs/47947683964). This is not verification of post-commit browser network loss, sleep, or crash. |
| P0 · WB-009/010 | Distinguish what works, what is blocked, and what has never been tested. | Provider key, route, budget and admission states are represented separately; the production console adapter registry remains empty until version-specific read-only acceptance. No route/model or real-console capability is qualified or admitted by this pilot. |
| P0 · WB-011 | Settle whether Gabriel has 12 or 13 specialists. | Resolved in draft #180 as a distinct thirteenth role for defensive review of approved, case-bound malware and memory artifact metadata. The supervisor remains orchestration, not a specialist. All 20 malware-memory catalog slots now have bounded local implementations, including typed indicator, coverage, timeline, provenance, lookalike, source-gap, and reconciliation reviews. All 20 remain unqualified pending exact-head CI and independent qualification. |
| P1 · WB-012/013 | Give analysts one operations view for urgency, ownership, escalations and approvals. | Local operations overview, triage/escalation inbox and governed planning-review workflow are implemented with separate urgency/exposure/confidence/freshness, provenance and reviewer boundaries. End-to-end operator acceptance remains open; response proposals do not execute external actions. |
| P1 · WB-014 | Link related incidents without treating a possible match as a fact. | Provenance-checked case associations and selected-report comparison exist; candidate/verified/no-match states and human confidence remain distinct, with audit history. Automated entity resolution and independent cross-case acceptance remain open; byte equality is not an incident link. |
| P1 · WB-015 | Make evidence and reports searchable, exportable and traceable. | Case evidence, report-generation history, tenant audit and run history have bounded search/pagination; sanitized case exports disclose omissions and viewers are denied detailed exports. Exact-head CI and full role/API/CLI export audit remain required; immutable report snapshots are not retained and remain a product decision. |
| P1 · WB-016 | Explain provider readiness, blocked models, and reserved or held costs. | AI spending links role-appropriate key checks and explains exact case preflight. The local ledger distinguishes reserved from claimed/charge-unconfirmed costs, with owner/admin-only lookup and reconciliation guidance. 13 hosted checks passed on PR #150; provider billing and production admission remain independent gates. |
| P1 · WB-017 | Explain recovery when tab visibility, pairing or capture confirmation is lost. | In-context recovery guidance now links relevant case or Live activity receipts, checks durable status before retry, and blocks blind retry when dispatch outcome may be unknown. Packaged Linux browser assertions exist; native Mac and actual VoiceOver operator acceptance remain open. |
| P1 · WB-018 | Let the local owner manage analyst and viewer access clearly. | Local owner/admin can add, disable, re-enable and switch analyst/viewer pilot accounts with fresh sign-in/revocation guidance. This is local pilot administration, not production multi-user identity; hands-on operator acceptance remains open. |
| P2 · WB-019/020 | Support a real team and give it control over its records. | Audited local organization-retention revisions, historical floor, legal holds and primary-store disposition boundaries are exposed. Production concurrent identity, SSO/MFA, organization-wide reporting, deletion across backups, verified backup/restore governance and production sign-off remain open. |
| P2 · WB-021 | Track which real security consoles and pages Gabriel supports. | Versioned compatibility packets now have a strict structural validator binding console/adapter/browser/extension/Gabriel build versions, read-only page scopes, denied-write/tab/account/drift checks, distinct owner/reviewer references, fixture/evidence digests, and rollback evidence. Generated Wazuh/DFIR-IRIS labs remain separate from real acceptance; the production adapter registry stays empty. Exact integrated CI is pending; independent unfamiliar-console checks and semantic/rollback acceptance remain open. |
| WB-022 | Keep analyst-reviewed response proposals separate from external actions. | Implemented as planning-only on stacked draft PR #181: exact-target, evidence-bound, idempotent proposals with expiry, distinct owner/admin review, revalidation and audited decisions. No external dispatch exists; any execution workflow requires a separate governed phase. |

## Wider project gaps carried forward from the original PRD and history

1. **Get reliable evidence from a console:** prove selected-tab scope, privacy redaction, stale/partial visibility, bounded read-only navigation/search and recovery in independently chosen lab cases. Human signs in; the default path needs no vendor API. UI differences cannot be assumed to have the same meaning.
2. **Qualify the AI, not just the account:** compare exact provider/model routes with disjoint independent test cases, benign lookalikes and partial visibility. Record privacy approval, price, budget exhaustion, cost holds, reviewer decisions and failure behavior. Keep unqualified routes and silent fallback off. OpenRouter/NVIDIA were requested historically; the newer DeepInfra routing support does not remove separate admission requirements.
3. **Prove the specialists collaborate:** confirm source links, disagreements, abstentions, supervisor handoffs, and recovery rather than requiring made-up certainty. The 13-role catalog contains 260 slots: 260 role-bound local implementations and 0 unimplemented entries; zero skills are independently qualified for model use. PR #181 now routes registered catalog tools through their bounded evaluator in the shared local executor, with runtime dispatch regressions for memory-dump integrity, malware/memory custody, authorization, reported malware indicators, and binary-analysis coverage assertions; exact-head validation is pending. Eleven earlier foundational tools are separate. Verify each tool’s required source data and outputs; a registered local implementation is not proof of live console coverage.
4. **Detect reported activity without overclaiming:** novel and authorized-assessment indicators are evidence-linked hypotheses, not verified zero-day discoveries. Add safe replay of existing telemetry, negative lookalikes, independent scoring, and explicit blind spots. No exploit execution or development.
5. **Treat hostile input as data:** convert outstanding elements of the draft hostile-evidence design into runtime and test evidence, including source integrity, handling embedded instructions, scoped tools, data minimization, separate privacy consent, and verified receipts.
6. **Protect learning and investigation records:** verify approved, evidence-linked memory only; expiry, correction, revocation, deletion and isolation of performance tests from learning. Treat simulator work solely as evaluation. Record license/consent for any third-party material used.
7. **Secure connectors, identity and transport:** only documented, read-only, per-role tools in the defensive build by default. Review tenant boundaries, complete inherited-tool exclusion, key custody, TLS, certificate renewal, dependency pinning, final-image scans, distribution and signed provenance.
8. **Make installs and upgrades survivable:** exercise clean install, upgrade from a prior version, restart, backup with original keys, restore, and rollback. Time recovery and measure CPU, memory, disk and cost on the 18 GB Mac. Confirm Windows and Linux before advertising parity; Linux ARM is not macOS.
9. **Make the UI match the release:** Gabriel is the user-facing name. Test error messages, accessibility, genuine screenshots, clear docs, and an operator runbook. Keep screenshots and Vercel demos separate from verified product behavior.
10. **Keep release evidence in one place:** identify build/source/image, tester and environment; capture expected/observed outcomes for each requirement; distinguish component CI, integrated browser tests, independent review, and human UAT. No install retest request until the needed feature is in the build.

## Order of work and non-negotiable gates

1. **Single-tab local pilot:** case → explicit browser selection → scoped consent → one read-only evidence receipt → Stop. Verify all denied paths too. No live AI required for this proof.
2. **Complete a supervised investigation:** evidence → specialist(s) → cited report → analyst review, with independent model and real-console evidence before enabling either.
3. **Finish analyst workflow:** triage, approvals, cross-case links, export, team roles, accessibility and recovery, with no external actions.
4. **Production:** independent security/privacy review, exact image and OS acceptance, documented operational owner and rollback, plus every advertised skill/console/model claim backed by results.

## Sources and evidence tiers

- December 5 workbench PRD, [original product PRD](PRD_GABRIEL_DEFENDER.md), [original requirement reconciliation](GABRIEL_REQUIREMENT_STATUS.md), and [release readiness](GABRIEL_PRODUCTION_READINESS.md).
- [Case chat and activity PR #138](https://github.com/emporiumtrading/gabriel/pull/138) and its [private Docker CI](https://github.com/emporiumtrading/gabriel/actions/runs/47530981600) apply to the PR revision, not Mac UAT. [Hostile evidence PR #133](https://github.com/emporiumtrading/gabriel/pull/133) is an open design draft, not runtime completion.
- [Skill ledger](GABRIEL_240_SKILL_DELIVERY_LEDGER.md), [private installer](GABRIEL_TEST_INSTALLATION.md), [browser guide](README.GABRIEL_BROWSER_CLIENT.md), and the project conversations about specialist coverage, production testing, and the December Mac installation.

## Implemented first pilot slice: local case pairing

The integrated code includes a **Connect a browser tab** entry point on case and chat pages. The analyst selects the tab in the extension, sends only its scope to the private workbench using a short-lived code, approves the proposal, and claims the connection from the selected tab. The browser lease then permits individually approved, read-only captures. No standalone gateway process, copied JSON or terminal command is required for pairing after installation. This supports one tab at a time; it does not enable background collection, navigation, AI sharing, or real-console compatibility.

### Historical hosted verification snapshot: December 6, 2026 (PR #139)

- **Exact pairing source:** `55941f547e3a10b8580a49a3d50903762353b146` in draft [PR #139](https://github.com/emporiumtrading/gabriel/pull/139). The [packaged Chrome and Brave TLS test](https://github.com/emporiumtrading/gabriel/actions/runs/47594837926) exercised case → selected tab and consent → approved read-only capture → server-confirmed receipt → case-side Stop. It confirmed no preapproval upload, one saved observation, and denial after revocation. The browser fixture used generated evidence.
- The [private Docker workflow](https://github.com/emporiumtrading/gabriel/actions/runs/47594837945) passed on hosted Linux x86-64 and ARM64, and the [database identity suite](https://github.com/emporiumtrading/gabriel/actions/runs/47594838073) and [bounded-provider/ARM64 workflow](https://github.com/emporiumtrading/gabriel/actions/runs/47594837937) passed. These are not native Mac, independent model or real analyst acceptance.
- Independently tracked changes: [#140 accessible activity](https://github.com/emporiumtrading/gabriel/pull/140) has a corrected test revision awaiting rerun; [#142 provider readiness](https://github.com/emporiumtrading/gabriel/pull/142) and [#143 case evidence browsing](https://github.com/emporiumtrading/gabriel/pull/143) passed their reported checks on separate draft heads; [#144 sanitized case export](https://github.com/emporiumtrading/gabriel/pull/144) stacks on #143 and is awaiting hosted checks. None is accepted as a combined release.

### Native Apple Silicon Mac acceptance: not run

Use the exact integrated release candidate, not the current default branch or an older image. Record source SHA, core image digest, extension build, macOS and Docker Desktop versions, browser family/version, date and tester. Start with a fresh private install and a generated two-tab fixture. Test Chrome and Brave separately:

1. Open a case and pair only the chosen tab. Confirm the adjacent tab is untouched and that scope is visible before any page text is shared.
2. Preview one generated item, decline once, then explicitly approve one capture. Verify exactly one receipt and its matching case evidence. Use no credentials or customer data in screenshots or notes.
3. Stop in the case. Verify the extension cannot capture again using that session, the case still has exactly one receipt, and a new pairing requires fresh approval.
4. Repeat after a browser restart and with a stale tab; record observed failure messages without bypassing certificate trust. Separately verify backup, restore and rollback for an upgrade candidate.

Do not characterize a draft, passing hosted tests, or Linux ARM64 as the exact Mac release acceptance.

## First integrated candidate (December 6)

This candidate combines the following exact source reviews on the recorded default-branch baseline. The earlier hosted results apply only to their own revisions. Rerun the full packaged browser journey, database identity, and private Docker jobs here before considering this candidate for native Mac acceptance. No merge, tagging, deployment, provider admission, or external response is implied.

| Review | Integrated source |
| --- | --- |
| [#139](https://github.com/emporiumtrading/gabriel/pull/139) | `0ea40795c5af831ee6f6610e1c6a1bdfcf9abaa1` |
| [#140](https://github.com/emporiumtrading/gabriel/pull/140) | `8709a08c38fb183ba5b4f8de1cc1559f843e7146` |
| [#141](https://github.com/emporiumtrading/gabriel/pull/141) | `9b322cda4444cc45caeb1f1f6ad7ecbdb1fe62fd` |
| [#142](https://github.com/emporiumtrading/gabriel/pull/142) | `61f444d3ff67e54eec5fad0c9e930e4cde252fdb` |
| [#143](https://github.com/emporiumtrading/gabriel/pull/143) | `21356508a09e6375225484fd92b683997c721e05` |
| [#144](https://github.com/emporiumtrading/gabriel/pull/144) | `a91a3f38bcef9c1b8392291d6a65278b00772af0` |

### WB-012 operations overview follow-up

The read-only Operations page lists open cases, accountable owners, and the latest saved supervisor run for the organization. Browser freshness uses the last server-confirmed capture receipt, not browser liveness or a risk signal. Case triage now records separate evidence-cited human judgments for priority, exposure and confidence, with revision retention and an assignment check. The queue sorts by explicitly recorded priority without inferring assessment from run or browser status. The queue passed all 13 workflows on PR #146; the triage changes passed 15 checks on PR #158, with one runner cancelled. Its cumulative follow-up PR #159 passed all 16. Timed escalation and operator usability acceptance remain open.

### WB-013 review inbox follow-up

The workbench can now show pending local closure proposals to their analyst requester or the organization's owner and administrators. Detail shows the local-only scope, proposed next step, submitted evidence links, and reviewer role. Opening a proposal does not record a decision. An authorized owner/admin may explicitly record approval or rejection on the exact pending proposal. Approval revalidates the original policy, requester, custody and evidence; the workbench cannot execute a closure. All 13 hosted workflows passed on PR #152, including the [identity suite](https://github.com/emporiumtrading/gabriel/actions/runs/47696351066). Pending local proposals can be routed to a named eligible owner/admin. Only the latest named reviewer can decide until an admin reassigns; historical routing stays audited. The workbench sends no notification and cannot execute a response. The routed review passed all 16 hosted workflows on PR #159. Timed escalation beyond this local hand-off remains open.


## First consolidated draft (December 7)

This is a single draft against the recorded master baseline and contains the first integrated candidate plus the seven follow-up workbench changes and one browser verification change below. These links provide historical evidence for exact heads; a green check on a stacked predecessor is not evidence for the new consolidated commit.

| Scope | Prior exact head and hosted evidence |
| --- | --- |
| Base pairing, activity, provider status, evidence inventory and sanitized export | [#145](https://github.com/emporiumtrading/gabriel/pull/145) `5a29555f374d8709c72b54f237c8df8d9dc87fcc`; 14 workflows including [packaged browsers](https://github.com/emporiumtrading/gabriel/actions/runs/47616171010), [private Docker](https://github.com/emporiumtrading/gabriel/actions/runs/47616170991) and [database identity](https://github.com/emporiumtrading/gabriel/actions/runs/47616171027). |
| Operations overview and read-only review inbox | [#146](https://github.com/emporiumtrading/gabriel/pull/146) `d6784e43433167b807c35e4928cc1e5185c5c90e`; [#147](https://github.com/emporiumtrading/gabriel/pull/147) `75cf30442d08c44adb0bbe684d426e6394f54aea`; 13 workflows each. |
| Local pilot accounts and receipt recovery | [#148](https://github.com/emporiumtrading/gabriel/pull/148) `c5e133abd67def075a765739ab95c33c6192279d`; [#149](https://github.com/emporiumtrading/gabriel/pull/149) `add59d7e398b06cd8c19695ab08593297ea93d5d`; 13 workflows each. |
| AI cost guidance and evidence comparison | [#150](https://github.com/emporiumtrading/gabriel/pull/150) `ff39012d2b6c6aa9bf8f417c917c7ade4562e26f`; [#151](https://github.com/emporiumtrading/gabriel/pull/151) `ddde59f6b8cceb33acf0b203288176ad2a7ec870`; 13 workflows each. |
| Explicit local approval or rejection, without execution | [#152](https://github.com/emporiumtrading/gabriel/pull/152) `57f3bdb78560a1c6ad66a35e4329565f5c7e2e12`; 13 workflows. |
| Packaged Pause and Resume coverage | [#153](https://github.com/emporiumtrading/gabriel/pull/153) `8af63df8ced38e7e0f5730cfd56069e0c6d60453`; [one path-filtered browser workflow](https://github.com/emporiumtrading/gabriel/actions/runs/47709189909) passed on Chrome and Brave. |

No merge or deployment is part of consolidation. The consolidated PR #154 head `2f50471f63d0d98050904feced70c3910fbd682d` passed all 14 hosted workflows, including [packaged Chrome and Brave](https://github.com/emporiumtrading/gabriel/actions/runs/47722716030). Later changes need their own evidence. Native Mac, analyst acceptance, independent model qualification and remaining register items are open. No production model or third-party action is enabled by this draft.

## Second consolidated review candidate (December 7)

This master-based draft carries the complete tree of PR #162 and updates this register only. It includes the tested PR #154 baseline plus the later increments below. Exact predecessor evidence is preserved for review; it does not replace fresh checks of this consolidated head.

| Added since PR #154 | Exact prior head and evidence |
| --- | --- |
| Recover the committed receipt after losing its confirmation body | [#155](https://github.com/emporiumtrading/gabriel/pull/155) `51538159d10c6c6b1786847475ccc13e2f8ffead`; [HTTPS regression](https://github.com/emporiumtrading/gabriel/actions/runs/47733440868); not real network loss. |
| Historical read-only console compatibility and production registry boundary | [#156](https://github.com/emporiumtrading/gabriel/pull/156) `263f3661a70de43acc67c240d5c206e93264cb71`; 14 hosted workflows. |
| Keyboard-only consent and navigation to the receipt after Stop | [#157](https://github.com/emporiumtrading/gabriel/pull/157) `ab5f19d992820bac9818b4459665d7ebd3212670`; [packaged Chrome and Brave](https://github.com/emporiumtrading/gabriel/actions/runs/47793931270); not actual screen-reader acceptance. |
| Evidence-linked case triage and named local reviewer routing | [#158](https://github.com/emporiumtrading/gabriel/pull/158) `156d03b44886da8eec2bad1924a1fc62e0f12301`; 15 checks, one cancelled; cumulative [#159](https://github.com/emporiumtrading/gabriel/pull/159) `a3e797ffa942bdbe522ccd33ee111e0dfb74736c`; all 16. |
| Explicit, evidence-bound candidate associations | [#160](https://github.com/emporiumtrading/gabriel/pull/160) `20b45bebee238db50ca39f2a6f4be2870406b95f`; all 16 hosted workflows. |
| Privileged governance and explicit disposition read denials | [#161](https://github.com/emporiumtrading/gabriel/pull/161) `b83c96844389a25052cdf8271a44bce324e7207e`; all 13 hosted workflows after [database retry](https://github.com/emporiumtrading/gabriel/actions/runs/47890739540). [#162](https://github.com/emporiumtrading/gabriel/pull/162) `1f28e1cd29dc5941f84273cb56431577e43c8425`; all 13, including [identity](https://github.com/emporiumtrading/gabriel/actions/runs/47910717994) and [packaged browsers](https://github.com/emporiumtrading/gabriel/actions/runs/47910718142). |

Before acceptance, record the exact consolidated source and image digests, native Mac Docker/Chrome/Brave and actual screen-reader results, external model qualification (not merely provider connectivity), and named human acceptance. The remaining engineering gaps in the register are not closed by consolidation. No merge, production deployment, or external response is included.

## Previous master-based review candidate (December 8)

Carries the complete PR #164 runtime and tests plus a CI-only budget change and these evidence notes. PR #163 passed 15 of 16 hosted workflows at `d914ec5ec03193d7ef5b8d7de717efbeaeab439f`. Its database retry passed the identity and defensive runtime gates, then was cancelled at the old 40-minute job limit during foundation verification. Do not count that as a completed release packet. PR #164 at `69a4634a89e854364357826b2a4862917e587f1f` passed all five path-triggered workflows; its database run passed foundation and exported the AMD64 candidate. This draft raises the single database job budget to 55 minutes so the existing checks and same-job image export have room for runner variance. It does not remove, reduce, or bypass checks. Fresh master-based results and independent acceptance remain required.

### Packaged browser process relaunch

The prior master-based draft PR #165 at `d28dc8b3f5322fdcb794518e27d124df1200925c` passed all 16 hosted workflows. The [packaged browsers](https://github.com/emporiumtrading/gabriel/actions/runs/47968806586) and [database verification and checked AMD64 export](https://github.com/emporiumtrading/gabriel/actions/runs/47968806655) apply to that commit only.

The generated browser lab now exercises a real Chrome and Brave process relaunch using the same profile after pairing a selected tab and previewing an unsubmitted capture. It checks that selection, pairing, preview, and consent do not resume and that no content was captured. The test separately revokes the old server lease; it does not infer revocation from process exit. The [path-triggered packaged browser workflow](https://github.com/emporiumtrading/gabriel/actions/runs/47985759659) passed Chrome and Brave on PR #166. This is not a browser crash, sleep, native Mac, or operator acceptance test.

### Local review attention flags

Pending closure reviews now surface a server-timed five-minute expiration warning and flag the newest assigned reviewer if unavailable. The inbox prioritizes active flagged rows without changing eligibility, sending notice, recording a decision, or performing a closure. These are refresh-time signals, not a background escalation log or workflow for escalating a finding. The scoped integration fixture covers reordering, no reviewer identity in the list, and no proposal execution. The corrected PR #167 head passed all 13 triggered workflows, including [database identity and checked AMD64 export](https://github.com/emporiumtrading/gabriel/actions/runs/48017776009).

### Organization governance attention view

Owners and administrators can find up to 30 cases with an active hold or an unresolved prepared primary-store disposition, with precise counts per case and links to the scoped case metadata. The view does not reveal reasons, record IDs, evidence bytes, digests, or other tenants. It cannot change a hold, execute a disposition, or attest to backups or secondary copies. All 13 triggered workflows passed on PR #168, including [PostgreSQL and export](https://github.com/emporiumtrading/gabriel/actions/runs/48031995841) and [packaged Chrome and Brave](https://github.com/emporiumtrading/gabriel/actions/runs/48031995832). Concurrent SSO/MFA and genuine backup/recovery acceptance remain open.

## Previous master-based workbench candidate (December 8)

This candidate keeps the complete runtime and test tree from `ae34a7808978ab5285348a58b78900e5ba858245` ([PR #168](https://github.com/emporiumtrading/gabriel/pull/168)); the only content additions are acceptance notes. It includes #166’s browser restart check, #167’s review attention flags, and #168’s organization governance queue after the 16-workflow baseline in #165. Run the complete hosted matrix on this exact head. Hosted Linux AMD64/ARM64 does not establish macOS or Windows operator acceptance. Keep this draft unmerged and do not deploy.

### Operator acceptance evidence sheet (unfilled)

Record an exact source SHA from the review candidate, checked image ID or digest **and architecture**, extension archive hash, OS/Docker/browser versions, UTC timestamp, test fixture, and tester. Keep the test on a private install with generated evidence and a trusted local certificate. Do not copy browser claim codes, provider keys, keyrings, tokens, or real evidence into any acceptance records. Use the [private installer and isolated backup/restore runbook](GABRIEL_TEST_INSTALLATION.md); do not overwrite an existing installation to run this checklist.

| Gate | Required observation | Status |
| --- | --- | --- |
| Native Apple Silicon, Chrome and Brave independently | On a fresh install, select one of two generated tabs; show that previews send no text before approval; decline once; create exactly one expected case receipt; Stop; old scope cannot send and saved receipt is still visible. Run once per browser with the exact version recorded. | Not run |
| Actual assistive technology | Use VoiceOver on Apple Silicon, keyboard only: announce selected tab and scope, unchecked consent, case receipt and Stop; record observed text, focus order, and any blockers. Browser accessibility tree and synthetic key checks are separate evidence. | Not run |
| Restart, sleep, or loss of connection | Record these as separate scenarios. Compare local selection/consent with server-side lease state and durable receipt count. After reconnect, confirm the old session is not usable after Stop; never rely on browser exit as proof of server revocation. | Hosted fixtures only; full operator scenarios not run |
| Upgrade and real recovery | On generated data in an isolated test installation, verify backup, restore to a new target, correct original keys, a retained receipt, access denials, and rollback. Record elapsed time and resource peak without collecting credentials. | Native operator run not completed |
| Independent qualifications | Record the approved console/version and access scope, model route and disjoint evaluation result, privacy review, and named reviewer decisions separately. Provider connectivity alone is not model qualification. | Not accepted |

Use one row per attempted gate and record expected result, observed result, pass/fail, and a sanitized evidence reference. An unrun or blocked gate stays open even when the repository is green.

### Candidate association review confidence

Revision 39 preserves earlier decisions as Unassessed. Privileged reviewers can append Low, Moderate, High, or Unassessed, backed by the two case-scoped evidence references and rationale. Confident candidates still show Unverified. A withdrawal must be Unassessed and preserves prior revisions. The label is not a probability, merged identity, shared incident, automatic match, or response instruction. Tests cover legacy migration, corrections, stale submissions and withdrawal; see the exact #170 results below.

The prior master-based PR #169 at `5d7e72a3b5f1b56651c841ffdbcd11b677439e4f` passed all 16 workflows, including the [exact pinned comparator image scan](https://github.com/emporiumtrading/gabriel/actions/runs/48081381534) on AMD64 and ARM64, [identity and image export](https://github.com/emporiumtrading/gabriel/actions/runs/48081381343), and [Chrome and Brave](https://github.com/emporiumtrading/gabriel/actions/runs/48081381328). This does not approve Alpine 3.25 or establish native Mac or production readiness.

### WB-013 manual finding escalation

An assigned analyst or an owner/admin can now hand off the latest evidence-backed human triage assessment to a different active owner/admin. The local inbox preserves scoped source links, the original assessment revision, escalation rationale, the proposed next step and the accountable reviewer. Only that reviewer can acknowledge receipt or decline. Submission and outcome are append-only and audited. They neither verify incident truth nor execute, notify, change case state or grant new permissions. Policy-driven timeouts or reassignment and operator usability acceptance are not verified by this change.

The preceding candidate-link confidence draft [#170](https://github.com/emporiumtrading/gabriel/pull/170) at `8f01eec8f5d2c43ff7749de9d34ee5bb0ec9c4cf` passed all 16 workflows, including the [database and compatibility checks](https://github.com/emporiumtrading/gabriel/actions/runs/48101296823) and [packaged browser lab](https://github.com/emporiumtrading/gabriel/actions/runs/48101296596). That evidence does not attest to this escalation change.

### WB-008 / WB-017 recovery after committed TLS response loss

The packaged Chrome and Brave lab now exercises a generated loopback TLS relay that sends only the first byte of the capture response after the authenticated workbench reports success, then breaks the transport. The extension labels the result unconfirmed, consumes the prior approval, and blocks a fresh preview until a separate receipts query resolves the outcome. The assertions require one upload, one durable evidence receipt, fresh approval for any further capture, and successful workbench Stop. This adds test coverage of a specific generated network fault; it does not establish sleep, abrupt process crash, or native Mac behavior. Packaged-browser results must be checked on the exact candidate head.

The prior escalation candidate [#171](https://github.com/emporiumtrading/gabriel/pull/171) at `38d7e99f3a66f68253da968ee8b5bc61a2bca989` passed all 16 hosted workflows, including [HTTPS role, audit and tenant isolation coverage](https://github.com/emporiumtrading/gabriel/actions/runs/48121132490).

### WB-008 abrupt browser exit recovery drill

The prior TLS loss candidate [#172](https://github.com/emporiumtrading/gabriel/pull/172) at `71c0c083fa14992534a5b9778b3a3804998c1cae` passed all four path-triggered checks. Both generated [packaged browser reports](https://github.com/emporiumtrading/gabriel/actions/runs/48145911956) confirm a committed response cut, receipt reconciliation without another upload, fresh consent, and workbench revocation.

The next packaged lab keeps the graceful relaunch and adds abrupt process-group termination, including one durable receipt and a second approved but unsent preview. It requires the same-profile relaunch to show no authority to preview or capture, including after reselecting the same URL. Only the original receipt may remain. The old lease is checked separately and explicitly revoked by the local operator; browser death alone is not represented as server revocation. This is an isolated Linux browser test, not OS-sleep recovery, arbitrary crash diagnosis, or native Mac acceptance.

## Consolidated review candidate (December 9 UTC)

This master-based draft preserves the exact product and test files of PR #173 and changes only this register. Its parent is master `372769608de39b19c29c513b469bf646b0804030`. It supersedes the earlier master-based review candidate #169 without merging or deploying. All workflow results below are from the completed predecessor heads, not this new exact head.

| Slice | Evidence and boundary |
| --- | --- |
| Candidate links | #170: all 16 hosted workflows. Migration 39 preserves prior review confidence as Unassessed; confidence is an analyst decision, not a confirmed incident or an automated match. |
| Local finding escalation | #171: all 16 hosted workflows. Migration 40 retains one human escalation per assessed revision and one outcome from the named eligible reviewer. Acknowledgment is local only and does not execute the proposed action. |
| Response lost after commit | #172: all four path-triggered workflows. Chrome and Brave each reconciled a generated committed TLS interruption with one durable receipt, no resend, fresh consent, and operator Stop. |
| Abrupt restart | #173 `72397c014034b8ece2dcde480b03356c6bfae07c`: the [packaged browser workflow](https://github.com/emporiumtrading/gabriel/actions/runs/48167433221) retained passing reports for Chrome for Testing 155.0.8059.84 and Brave 155.1.97.59 in hosted Linux. Graceful and abrupt relaunch preserve earlier receipts without carrying forward local pairing, preview, or consent. The operator revokes the still-active old server lease separately. |

### Acceptance outstanding

- **Native operator verification:** Test the exact source and packaged artifacts on Apple Silicon Docker Desktop with Chrome and Brave and actual VoiceOver. Record suspend/resume separately from graceful and abrupt browser exit and interrupted TLS. Restore an isolated generated backup into a distinct target and verify access and custody. None has been recorded for this candidate.
- **Team and governance:** Concurrent SSO/MFA, a policy for timed escalation/reassignment, and independently reviewed backup/recovery remain unverified. Do not imply the local browser claim flow is team authentication, or that a primary-store disposition covers backups.
- **Source and model:** No production console adapter or model route is admitted by this candidate. Validate a separately authorized unfamiliar console and retain a named owner and reviewer for any future admission. Provider connectivity and historical source-specific lab runs are not independent qualification.
- **Specialists:** The 260 role-bound local implementations are not independently qualified. The thirteenth role is in draft PR #180; all 20 of its catalog slots are implemented unqualified, with zero unimplemented entries. Do not infer cross-case automated matching from evidence comparison or from manual candidate-link confidence.

Run the full hosted matrix on the exact consolidated head, with passing container, installation, browser, database and multiarchitecture security checks before any offline operator acceptance. Keep the draft unmerged and production unchanged.

### UTC accounting regression in the consolidated matrix

The first #174 head `6d25ca47c864d51a52b4e839dbc0fbddc13ae597` passed 15 hosted workflows, including [database identity and export](https://github.com/emporiumtrading/gabriel/actions/runs/48190714543) and [the packaged browsers](https://github.com/emporiumtrading/gabriel/actions/runs/48190714597). The [minimal-base run](https://github.com/emporiumtrading/gabriel/actions/runs/48190714486) passed ARM64 but failed one AMD64 component assertion as the integration run crossed UTC midnight. The assertion incorrectly required both rounds to be counted in the current day despite the ledger closing the old day. The corrected fixture checks the exact two recorded upper bounds, zero unfinished slots, and day/month totals against the sampled UTC bucket. A deterministic PostgreSQL regression tests a prior-day settlement, a new-day settlement, and a late reconciliation across a month boundary. No production accounting, model policy, base image, or scan threshold changed; retest the complete matrix at the corrected head.

### WB-014 selected-report indicator comparison

On two explicitly selected investigation cases, a local owner/admin can compare reported forensic artifact digests from two stored specialist fact reports. The comparison is limited to present assertions without a reported digest mismatch and at most eight scoped source receipts. It checks the cited local records and their custody before returning a candidate or no-match result, lists receipt links rather than raw digests or aliases, and deduplicates repeated observations. Unavailable, contradictory source bindings and unsupported inputs do not get a match status. A reported indicator match is not verified artifact identity, a confirmed incident, independent corroboration, or an automatically saved relationship. General entity resolution and authorized console acceptance are still open.

The prior corrected #174 head `8e5de4af95fd58497cac75a1bd170ecc0205ec53` passed all 16 checks, including [both architectures of the minimal-base run](https://github.com/emporiumtrading/gabriel/actions/runs/48213092716), [database and reviewed export](https://github.com/emporiumtrading/gabriel/actions/runs/48213092663), and [packaged Chrome and Brave](https://github.com/emporiumtrading/gabriel/actions/runs/48213092723).

The first #175 matrix found a generated test manifest using an unsupported analysis label. The strict parser correctly refused it, so the test never reached its intended no-match assertion. The fixture now uses the existing file-metadata label and checks its schema before submitting the HTTPS comparison. Runtime admission, denied-input behavior, and source verification were not relaxed.

The next #175 run reached and passed comparison, deduplication and provenance assertions, but its final generated corruption fixture could not write the read-only object. The fixture now flips one ciphertext byte and restores the object's original mode before requesting verification. Production evidence access and storage permissions are unchanged.

### WB-013 optional escalation review targets

The operator may now choose an elapsed review target when recording a finding escalation. The inbox prioritizes overdue and unavailable-reviewer requests, using server time and membership on each refresh. A target is not an SLA, notification, reassignment, expiry, permission, or external action. A named eligible reviewer can still decide after the target. The original request and outcome remain immutable, and the historical migration does not infer any target.

The preceding corrected #175 head `2743c49f27abc11127eb3f08d69fe941f255d7fe` passed all 13 path-triggered workflows, including [database and authenticated HTTPS provenance](https://github.com/emporiumtrading/gabriel/actions/runs/48261085009) and [packaged Chrome and Brave](https://github.com/emporiumtrading/gabriel/actions/runs/48261085425). That evidence does not attest to the new review-target change.

### WB-020 generated restore governance rehearsal

The private installer CI journey now checks that a backup cannot be restored with unrelated generated keys, that a modified dump is rejected before service startup, and that a successfully restored project cannot be overwritten with a second restore. The distinct target must preserve the evidence custody chain, deny the pre-backup cookie, retain the historical retention floor and active hold coverage, and refuse an attempt by the hold creator to release it. The CI artifact records these outcomes without secrets, evidence identifiers or hashes. This is a generated-fixture Linux Docker rehearsal, not native operator or backup-policy acceptance.

### WB-013 replace an unavailable escalation reviewer

An owner or administrator can record a reason and choose a distinct active owner or administrator to replace an unavailable reviewer on a pending escalation. The original assignment, replacements, evidence binding, and review target remain visible; submitting an old form cannot transfer or record a review against the new assignment. An acknowledgment or decline cannot be reopened by replacement. No notifications, automatic routing, authority over external systems, or case resolution are implied.

The first reviewer-replacement draft passed the PostgreSQL, HTTPS workbench, packaged browser and private installation workflows; the ARM64 minimal-base comparator found a stale browser lease on database restart and a separate claim-page failure. The restart fixture now verifies that stale peers are denied while engineer reconciliation returns the same durable receipt. It deliberately tests stale leases on the restored copy and preserves the live-restart branch for a still-current lease. The installation fixture allows one newly authenticated session only if the page explicitly reports ticket expiry; any other denial, or a second expiry, still fails. Browser lease and claim lifetimes are unchanged.


### Cumulative candidate status · December 10, 2026

The cumulative implementation candidate is draft [PR #180](https://github.com/emporiumtrading/gabriel/pull/180), with draft [PR #181](https://github.com/emporiumtrading/gabriel/pull/181) stacked directly on it. PR #180 targets `fix/gabriel-uat-restore-heartbeat-probe`; #181 targets #180's feature branch. Both remain drafts. The PR metadata and validation section of #181's description hold the current exact head and base; every push invalidates previous workflow results. The merge base and ancestry were verified after publishing #181's rebased head. Do not use any older run as evidence for either current head.

At parent head `747376e04e6afff3082bf0253c4fb6cf8d7c9ba1`, 10 of 14 workflows had succeeded and 4 were still running at 05:13 UTC, with no failures. That snapshot applies only to the parent SHA; this completion-register refresh and path-filter fix trigger a fresh exact-head matrix. Hosted CI does not establish native Apple Silicon/VoiceOver acceptance, independent model/skill qualification, or operator UAT.

The current candidate carries the reviewed workbench flows, local analyst/viewer administration, triage/escalation and approvals, provenance-based candidate associations and selected-report comparison, retention and generated backup/restore rehearsal, thirteenth specialist integration, evidence/report/audit/run history search and pagination, and separate local response proposal planning. The remaining implementation and acceptance items below are still open; draft status or source-specific historical results do not close them.

## Remaining work to close before declaring only external acceptance open

- Run and retain the full exact-head workflow matrix, including x86/ARM64 and PostgreSQL recovery jobs, and confirm final image scan, provenance and export evidence.
- The 14 original Malware, Memory & Exploit Analysis catalog gaps now have bounded local implementations. [The typed contracts](GABRIEL_MALWARE_MEMORY_SKILL_CONTRACTS.md) remain a review artifact; exact-head CI and independent qualification are still required. All 20 role skills remain unqualified. Independently qualify every skill intended for activation and exact model configuration before any admission.
- Complete implementation gates still identified by the Workbench PRD and original project plan: production concurrent identity with SSO/MFA and recovery; organization-level reporting and retention/backup policy; a staffed operations and approvals workflow beyond current local review; validate safe exports across roles and decide whether immutable report snapshots are required; versioned compatibility ownership and unfamiliar-console handling; signed release provenance, measured load/cost and tested rollback; and governed response execution, which remains outside this planning workflow.
- Independently qualify every skill intended for activation and each exact model/provider route with disjoint evidence sets before admission; unqualified entries remain unavailable. Hosted code tests do not substitute for that independent review.
- Complete authorized real-console checks and native Mac acceptance on the exact candidate image using Apple Silicon Docker Desktop, Chrome, Brave, and VoiceOver. Record source/image/browser versions, outcomes, defects, operator and analyst sign-off in the UAT record.

A requirement moves to “only external acceptance remains” when its implementation is present on the cumulative candidate and reviewable with source-bound evidence. Draft status, a successful workflow on a different SHA, or a generated fixture alone is not acceptance.


### WB-022 governed response proposal workflow · December 9, 2026

Draft PR #181 adds a case-linked proposal workspace. Analysts can submit one of five bounded operation types with an exact target reference, rationale, expected effect, prerequisites, dependencies, rollback, verification, and current ready evidence. The request is idempotent, expires within one hour, and cannot cross case boundaries. An owner or administrator distinct from the requester may accept the plan for planning or decline it; the decision is bound to the proposal digest and rechecks evidence digest, context, custody head, case state, and expiry. Proposal and decision events are audited. The database schema gives the application role no delete or external action privileges.

Acceptance records review of a plan only. There is no proposal dispatch API or integration to a console, provider, or case-resolution endpoint. Fast proposal tests passed locally before rebase; the current environment has no pytest and package installation is blocked. Python compilation and `git diff --check` pass on the published branch code. Database-backed and workbench integration tests plus the exact-head CI matrix remain pending. The branch is stacked on draft PR #180.
