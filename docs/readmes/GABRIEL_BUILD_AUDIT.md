# Gabriel build audit

The integration branch is [PR #192](https://github.com/emporiumtrading/gabriel/pull/192). Use [Checks for the current commit](https://github.com/emporiumtrading/gabriel/pull/192/checks) for build results. Older entries below describe specific commits and do not establish the status of later changes.

## Verdict

The [implementation and acceptance review](GABRIEL_IMPLEMENTATION_REVIEW.md) links all 46 original and pilot requirements and all 22 Workbench requirements to the candidate source. It separates local behavior, limited coverage and the deferred response phase.

**The local workbench is implemented. Full PRD delivery remains open.** Gabriel can record cases, collect approved evidence, show specialist and review activity, and manage local accounts and permissions. A successful build verifies the checks that ran on that revision. Production console support, model qualification and release acceptance each need separate evidence.

## Changes to the local workflow

- In an open investigation, **Check the next snapshot** inspects at most eight recent eligible inputs after consent. Gabriel selects one supported event snapshot and its matching playbook. A separate member must have approved that exact plan. Missing required coverage stops the run. A retry with the same request ID reuses its result. **Filter this saved snapshot** checks the current approval and source receipts, then filters by event type, optional time range and record limit. It reports omitted rows and known gaps. The filter cannot contact a vendor service.
- Operations lists up to 50 older untriaged hunt results for review. A triage decision about another input leaves the match visible. No incident, external notification or automatic response follows.
- Owners and admins can download aggregated organization activity for 1, 7, 30 or 90 days, alongside current workload, storage, holds and policy counts. Each report includes a digest and an audited receipt ID. The report excludes case text and evidence contents.
- The [installation guide](GABRIEL_TEST_INSTALLATION.md) explains backup authentication and the new requirement for a separately trusted checksum when restoring a legacy manifest. The [console lab guide](GABRIEL_CONSOLE_LAB_RUNNER.md) covers the isolated read-only comparison.
- After restore, prior sessions, worker grants and browser leases are retired. Recovered historical memory needs a new proposal and review. `assess-backup` checks archived object IDs against current holds and removals and reports later memory invalidations.
- [Offline signature verification](GABRIEL_OFFLINE_PROVENANCE.md) binds release, model and console evidence to distinct external signing keys and a pinned policy. It grants no runtime authority.

## Build and recovery

The image build installs exact signed Alpine package versions rather than a mutable upgrade set; a newer repository publication fails closed until the reviewed pin is advanced. Alpine x86_64 and aarch64 package revisions are pinned separately because upstream publishes some revisions asynchronously. Python runtime, signer, test and browser-harness dependencies are exact-version and SHA-256 locked for their supported platforms, and the browser test download is SHA-256 checked. Scanner images are pulled by immutable digest and recorded before use. Current production-image scanner findings are assessed in [identity-runtime OpenVEX](../../gabriel/security/identity-runtime.openvex.json); that assessment is exact to the pinned runtime and must be revisited when package inputs or executed code paths change. Package signatures, TLS checks and the security scan remain required.

The image includes local hunt plans and organization sign-in validation. Schema 62 accepts extension 0.4.1 and keeps older lease receipts. Schema 61 adds separate retention settings. Schema 60 adds reviewer assignment history while preserving the original schema 59 checksum and the first reviewer on existing records. The upgrade rehearsal starts at schema 28 and checks retained accounts, keys and encrypted evidence. Fresh recovery checks also inspect elapsed time, backup sizes and restored evidence counts.

A hunt now saves the approving reviewer, review time and exact plan digest. Only a different team member may run the approved version. The generated browser lab uses the authentication plan for sign-in events and refuses missing required sources. A real sign-in or verification challenge still stops collection. The workbench shows separate states for expired access, closed cases, exhausted tasks and missing heartbeats.

## What an analyst can do today

- **Start a local private installation.** Prepare the Docker project, create its first owner, and start the workbench. The install generates separate database credentials, encryption keys and local TLS material. The first account is local to that installation.
- **Create and manage local accounts.** An owner/admin can create or disable analyst and viewer accounts. This is local pilot account management. Team members can sign in independently and disconnect without ending another member’s session. Owners/admins can reset analyst/viewer passwords; this revokes that member’s old sessions, and they sign in again with the new password. This remains local account management, not production team SSO.
- **Open and organize investigations.** Create a case, inspect its persisted case details, timeline, evidence metadata and custody record. The workbench uses the real PostgreSQL case store, not fabricated incident counts.
- **Connect one chosen browser tab to a case.** Install the browser extension separately, select the tab, pair it with the case, inspect the read-only scope and approve a capture. Page capture and sharing to AI have separate approval gates. Use Stop or cancel to revoke future access. The security-console login stays human-operated.
- **Review evidence.** Search and filter a case’s evidence inventory, move through bounded pages, inspect custody, and request evidence content explicitly when the role allows it. Sanitized exports omit identifying and sensitive fields; detailed metadata export is role limited.
- **Ask Gabriel about case evidence, when an AI route is available.** Chat submits a supervised case run only after explicit AI-sharing consent and readiness checks. Live activity shows persisted supervisor/specialist states and linked evidence. A model answer is an unreviewed assessment until a human reviews its sources and limitations. Current production model admission is empty, so do not assume chat inference is enabled in the normal private installation.
- **Inspect operations and handoffs.** Review the local operations overview, case assignments, triage judgments, escalations and the review inbox. The overview shows a bounded queue of visible handoffs, with overdue or unavailable-reviewer items first. A hunt candidate links to human triage with its event-snapshot evidence prefilled; an analyst can then route a local escalation to a different owner/admin. These records do not cause an action in a vendor console.
- **Save local search ideas.** Save bounded, case-scoped search drafts encrypted inside Gabriel. Analysts see their own drafts; owners/admins can review all. The saved view reports a non-executing syntax status for recognizable Sigma/KQL/SPL/EQL text in Gabriel’s narrow canonical-event subset; other formats are marked unsupported. A subset match does not validate a vendor engine. Drafts remain inert and cannot be sent to a console or executed.
- **Review response plans.** An analyst can submit a bounded, evidence-linked plan. A distinct owner/admin can accept it for planning or decline it. Acceptance is only a review decision; no containment or remediation request is sent.
- **Check browser, AI and audit state.** The workbench exposes browser/source health, AI spending/readiness, audit activity, local provider-key pages, specialist views, memory controls, and reports/history. These screens report what the installation has recorded; they do not imply a live source, qualified model, verified detection, or production integration.
- **Back up, restore or rebuild locally.** The installer has operator-led backup, same-source restore to a fresh target, and forward rebuild workflows. Original encryption keys must be protected separately. The restore rehearsal is bounded and is not a full disaster-recovery service.

### Specialist views

Gabriel currently presents thirteen specialist areas. They are role-bound analyst/supervisor views with local bounded skill implementations; that is not proof that an AI model has been qualified for the role or that every real source tool is connected.

1. **Telemetry health:** identify missing or stale visibility and collection failures.
2. **Alert triage:** review alert context and plausible benign explanations.
3. **Incident scoping:** map supported entities and timelines while keeping unknown scope visible.
4. **Threat intelligence:** review supplied matches, attribution and limits.
5. **Threat hunting:** choose one of five versioned local playbooks that an owner/admin approved for its exact manifest; a different member runs it against a supplied case event snapshot. Runs cap at 256 events and 32 source records, include benign alternatives and evidence links, and perform no console queries, model calls or actions. Owner/admin approval is recorded per exact manifest and enforced at run time; the reviewer cannot run that version. A missing-source stop uses only the snapshot’s declared gaps; Gabriel cannot verify completeness of that declaration. Live connector searches, proactive scheduling, query-side missing-source and spend stops, and effectiveness evaluation remain open.
6. **DFIR evidence:** review supplied integrity and custody assertions.
7. **Detection engineering:** review expected and unexpected detector test outcomes.
8. **Exposure and vulnerability:** consider reachability, mitigation and exposure priority.
9. **Identity and access:** review authentication and authorization changes.
10. **Cloud and supply chain:** review configuration and component findings.
11. **Response and remediation:** analyze dependencies and recovery readiness; no action executes.
12. **Recovery and learning:** review recovery checks and proposed lessons.
13. **Malware, memory and exploit analysis:** bounded integrity, custody and metadata review of approved artifacts; it does not authorize exploit activity.

All 260 catalog skills (20 per role) have bounded local implementations. None is independently qualified or admitted to production. The supervisor orchestrates work; it is not a fourteenth specialist.

### Typical case workflow

**Owner prepares the local installation and reviews the exact hunt-playbook manifest → analyst creates a case → analyst selects and pairs one browser tab → analyst reviews scope and approves a read-only capture → Gabriel stores a source-linked evidence receipt → analyst reviews evidence/custody and coverage → analyst may request a bounded supervised run after AI readiness and a separate sharing approval → analyst follows persisted supervisor/specialist activity → reviewer checks claims, alternatives and cited evidence → if a local hunt flags a candidate, analyst follows its link to record human triage against the supplied snapshot and may route a local escalation to a different owner/admin → analyst may record a planning-only response proposal → owner/admin reviews the proposal → no external console action occurs.**

## User setup, in plain terms

The documented first-use path is a **local POSIX host** with Python 3.9+, Docker Engine or Docker Desktop, and Compose v2. Native Windows execution is not supported by this installer increment. Use an operator-owned directory outside the source checkout and outside synced/shared folders.

```bash
python3 tooling/scripts/gabriel_install.py prepare "$HOME/gabriel-private-test"
python3 tooling/scripts/gabriel_install.py initialize "$HOME/gabriel-private-test" --organization 'My private lab' --username owner
python3 tooling/scripts/gabriel_install.py open "$HOME/gabriel-private-test"
```

1. **Prepare** builds and pins the local app image for that installation and creates private database, evidence/provider encryption and local certificate material. It does not copy a developer’s provider key.
2. **Initialize** creates one organization and owner. The owner password is entered privately and stored as an Argon2 hash; there is no default password.
3. **Open** asks for the owner password, starts the services and opens the local HTTPS claim page. Claim the one-use ticket within 60 seconds. Trust only this installation’s CA in a dedicated local browser profile; never disable certificate checks or trust an unknown CA globally.
4. **Connect a browser.** Open a case and choose **Connect a browser tab**. Download the matching package, install it in a dedicated Chrome or Brave profile where permitted, then enter the extension ID. Follow the [case pairing steps](README.GABRIEL_BROWSER_CLIENT.md#connect-one-tab-from-a-case). The workbench handles the gateway.
5. **Add a team member if needed.** Owner/admin uses **Team members** to create an analyst or viewer with a local username and password. The member opens **Switch account** in the workbench and signs in; sessions remain independent. Disabling a member revokes that member’s sessions.
6. **Review hunt playbooks before use.** An owner/admin opens **Review local hunt playbooks** from the attack-review page and records an approval or rejection with a reason for the exact version. Another member must run an approved version; a changed manifest requires a new review. This enables only the bounded local analysis, not console queries or detection qualification.
7. **Treat AI keys as credentials, not activation.** Store an approved key through the workbench’s key flow, but do not expect inference merely because a key is present. Provider egress, billing checks and exact model/role qualification are separate gates. `--ai-egress` explicitly selects the reviewed fixed-host proxy overlay where that pilot path is approved.
8. **Use `status` and `stop` deliberately.** `status` reports service health, not detection quality. `stop` closes the workbench, revokes its session and stops PostgreSQL while retaining volumes. Re-open after stop/restart with a fresh login/claim.
9. **Protect recovery material.** Back up the evidence/provider encryption keys separately. Restore only to a new prepared project using the same image, compatible recorded build provenance and matching original keys; do not restore over an existing database or evidence volume.

The installation is not a hosted multi-user service. Its app/database network is private and does not have admitted provider egress by default; the optional AI overlay uses a fixed-host CONNECT proxy rather than broad workbench egress. Local CA and service certificates need operator renewal. The installer checks 2 GiB per input and 2 GiB expanded across up to 32,768 encrypted objects. Production capacity needs a representative restore drill. Do not run inherited offensive-stack installation commands.

## Workbench PRD audit (WB-001–WB-022)

| Requirement | Implementation on the [PR #192 integration branch](https://github.com/emporiumtrading/gabriel/pull/192) |
| --- | --- |
| WB-001 case-scoped connect action | Implemented in the case workflow. |
| WB-002 integrated pairing/gateway | The case provides a version and checksum checked extension download, setup instructions and an integrated gateway. The user installs it and grants the browser permission. |
| WB-003 scope and expiry | A case, member, organization, task, extension, browser, tab, document and declared account must match the grant. Expiry, revocation and scope changes require fresh authority. |
| WB-004 preflight | Before capture Gabriel shows the selected routes, qualifications, key scope, budget, consent and coverage. Sign-in and verification challenges return control to the analyst. AI dispatch checks the actual inputs again. |
| WB-005 consent | Built locally. Page observation consent is distinct from AI-sharing approval. Each approved AI run stores a scoped grant covering case, source evidence, selected browser leases, model/provider and key scope; grant and Stop withdrawal are audit events. Stop revokes consent for future run work. Cross-case and browser interruption/revocation acceptance remains; already transmitted provider data cannot be recalled. |
| WB-006 persisted live activity | Implemented locally and covered by CI. Human acceptance of refresh, interrupted, failed and blocked states remains. |
| WB-007 shared case/run/evidence links | Each turn and its activity have case-scoped links that work beyond the first page. Both show the original input, saved specialist rounds and final report when present. Human review of the full workflow remains open. |
| WB-008 Pause/Resume/Stop | Pause consumes the preview. Resume checks current scope. Stop clears local authority and requests server revocation. After an interruption the extension flags unconfirmed outcomes and checks the pending request, sequence and lease before clearing a lost capture response. |
| WB-009 readiness vs key presence | Implemented locally; no production model route is admitted. |
| WB-010 truthful console support | Implemented fail-closed. The production adapter registry is empty. |
| WB-011 specialist roster | Implemented as 13 roles; 260 bounded skills exist but remain unqualified. |
| WB-012 operations overview | Operations separates owner, priority, exposure, confidence, freshness and unassessed compliance. Verified local hunt results suggest urgent review without altering the analyst’s judgment. Visible Operations and review views check for local reminders every 30 seconds. |
| WB-013 triage/escalation/review | The review inbox links to evidence, human handoffs and evaluator follow-ups. At deadline or loss of reviewer access, the reminder goes to owners and admins. The named reviewer keeps decision authority. Batch decisions are limited to ten eligible routine reviews. External paging and staffed response require separate arrangements. |
| WB-014 cross-case association | Owners and admins can compare receipts, exact references and event pairs across cases. Timeline candidates require a shared supplied identity or service, different fact types and different source contents within 15 minutes. No automatic association, identity confirmation or causal verdict follows. |
| WB-015 search/pagination/export | Bounded history, filters and exports disclose omissions. Viewers get the reduced report. Raw exports require an authorized content role. Owners can record external copy disposition. Gabriel cannot verify deletion outside the store. |
| WB-016 provider/spending explanation | Implemented locally. Real billing reconciliation and admitted-route behavior remain. |
| WB-017 contextual recovery | Route-specific recovery links and receipt checks cover stale or failed operations. The extension shows interrupted scheduling, unresolved captures and restart warnings. Recheck browser health and case receipts before new consent. |
| WB-018 local analyst/viewer administration | Implemented for local pilot accounts: separate concurrent sessions, independent disconnect, and owner/admin password reset for analyst/viewer accounts with old-session revocation. This is not shared production identity. |
| WB-019 production identity | Built for opt-in local installation: OIDC authorization-code/PKCE, one-time state and nonce, issuer+subject mapping to pre-provisioned members, OIDC-only sign-in, member link/unlink, and session revocation. The installer supports offline settings validation/storage and local member linking. Live IdP/MFA behavior, managed owner recovery, and independent identity/security review remain acceptance gaps. |
| WB-020 retention/backup governance | Administrators preview record counts, review periods, hold counts and the evidence floor. An audited revision controls memory expiry, evidence minimums and separate case, audit and backup review ages. Backup assessment checks snapshot age, primary removals, holds and later invalidations. External copies need owner review. |
| WB-021 real-console registry | Discovery suggests page types from visible headings and stops when a known layout changes. Offline verification compares a new console packet with a signed baseline. Generated Wazuh and DFIR-IRIS labs exercise restricted read access. The production registry stays empty pending version-specific approval. |
| WB-022 response proposals | Implemented as planning/review only. No external dispatch, execution, effect reconciliation or recovery adapter exists; execution is a separate governed phase. |

### Using the new controls

1. Open **Operations** or **Review inbox**, then **Open current reminder queue**. A saved hunt match or urgent assessment starts a 15-minute reminder. Elevated assessments use one hour. A handoff uses the selected deadline, otherwise the same defaults or 24 hours for other priorities. The five-minute warning and the deadline come from stored timestamps. The page checks every 30 seconds while visible without prolonging the login. Reopening the page recalculates the queue after downtime. No closed-browser paging is provided.
2. In **Operations**, open the candidate scan as an owner or admin. Inspect each paired event’s report and source receipt before recording an association. The scan covers at most 50 recent cases, 128 recent artifacts, 32 matching keys and 256 verified sources. It shows at most 20 timeline pairs from up to 256 events per reference. Separate bytes can still describe the same underlying event.
3. If sharing is interrupted, check **Browser health** and the case receipts. Use **Check capture receipts** after a lost reply. If a tab changed, a scheduled review was interrupted or the previous lease may still be active, stop the old connection in Gabriel, then select the correct tab and grant new consent. The extension keeps up to 64 recent interruption markers for a day, each with only a random key and attempt time. It cannot confirm server revocation after a process exit.
4. In **Organization data governance**, use **Preview policy effects** before saving. The longest evidence minimum remains binding. Shorter memory ceilings apply to existing references, and raising a ceiling cannot revive one. Review periods for closed cases, audits and backups guide manual decisions. Check each archive with `assess-backup`.
5. For a restore, allow temporary disk space for the larger compressed input and space on the target for all expanded objects. The [installation guide](GABRIEL_TEST_INSTALLATION.md) gives the checks, limits and fresh-target procedure.

## What still needs acceptance

The [implementation register](GABRIEL_IMPLEMENTATION_REVIEW.md) maps each requirement to source and names the remaining reviewers. The following boundaries apply to this local candidate.

- **Access and platform support.** Verify the actual organization identity provider, MFA, recovery, session revocation, TLS trust and concurrent users. Run the supported browser journeys on Windows and with assistive technology. Native Mac user testing is tracked separately.
- **Source support.** Confirm the version, owner, license, account, page structure, least permissions, negative tests and rollback for each requested console or connector. Only generated labs exercise a version-specific service search. The browser can inspect approved views and stop on changed structure. A page hint cannot authorize a click, arbitrary query or write.
- **Model quality.** Independent reviewers must seal a rights-cleared holdout, check source lineage and original answers, and qualify each intended model, role, skill and fallback. A saved key or fixture score cannot admit a route.
- **Operations.** Verify staffing and escalation timing, real source coverage, provider billing, retention obligations for downloaded copies, and recovery and rollback under representative load. Local review periods never authorize deletion. External copies remain under owner control.
- **Release.** Check security and privacy against the deployment, verify the final images, signatures, dependency inventory and scans, and obtain release approval. PR checks and local rehearsal results apply only to the tested revision.
- **Separate phase.** GAB-036 through GAB-038 and WB-022 cover external execution and recovery. The current scope ends at proposal review. No external response is enabled.

## Historical engineering notes

Earlier states below describe their original revisions. Use the current tables above for status.

### 13 December 2026 implementation update

The organization environment inventory now tolerates an unverifiable saved event snapshot: it omits that snapshot's source references, counts the omitted record, and continues rendering the remaining inventory. This matches the per-case snapshot history behavior and prevents one invalid historical record from making the whole organization view unavailable. Added in code commit `fcbb493b3695f7acde82e45e2c22e3ad494be63a`. At that code head, all 15 GitHub Actions workflows were queued with no completed results and Vercel was pending. No tests were run for this incremental change.


### 13 December 2026 implementation update

Both case and organization environment views now omit, count and explain saved event snapshots that fail integrity or version validation. The case page reports the latest snapshot as unavailable and links to the saved hunt history; the organization page retains other inventory rows and excludes references from invalid snapshots. This closes the failure where one invalid historical record could make an entire environment view unavailable. Implemented at code commit `4913a46f5b17b20c5ad5cc8b6ec8d19656eef667`. No tests were run for this incremental change; exact-head Actions results remain pending.


### 13 December 2026 implementation update — installer TLS setup recovery

Installer TLS credential publication now removes an incomplete database or Toolbus TLS generation, plus its temporary receipt, when setup fails or is interrupted before publication. After the receipt is switched, the generation is retained even if syncing the parent directory fails, avoiding a receipt that points to deleted files. This prevents failed attempts from consuming the bounded TLS-generation history. Implemented in code commit `b3c06badd9d680221ebb0d565b09ad7122b58b51`. No tests were run for this incremental change; the latest exact-head workflow status must be checked on the final PR head.


### 13 December 2026 implementation follow-up — preserve TLS receipt integrity

TLS setup cleanup now checks the active receipt before removing a generated directory, so an interruption immediately after receipt replacement cannot leave that receipt pointing to deleted credentials. Temporary receipt and directory cleanup is best-effort and preserves the original setup failure. Implemented in code commit `8e087d7582ba67a8ba4766b7bb0d525c28a418b5`. No tests were run for these incremental installer changes.


### 13 December 2026 implementation update — fresh installer failure cleanup

A newly prepared local installation now removes its partially created private root if database secrets, provider/evidence keys, TLS setup, or manifest publication fails or is interrupted. Cleanup is limited to the root that this invocation created and preserves the original error. Implemented in code commit `fbb7cd508b136a9a6b48c13dcb22bec00f1462b6`. No tests were run for this incremental installer change.


### 13 December 2026 implementation update — setup failure message

The installer now reports a prepare-specific failure code and says cleanup of the newly created partial installation directory was attempted, matching the fresh-setup cleanup behavior. This avoids telling the operator that state was retained when the target directory may have been removed. Implemented in code commit `ffd3e38c9b19418987f0e573acab1f8b81cb2c3f`. No tests were run for this incremental change.


### 13 December 2026 implementation update — route-specific denied states

Workbench access-denied recovery now gives operations, environment and finding-escalation pages distinct guidance: an unavailable queue is not described as empty, environment access denial is not described as missing coverage, and escalation state is not assumed to be unchanged. Other routes receive a generic access recovery message that does not reference unrelated operations or escalation actions. Implemented in code commit `53b4f830bb787ceb2d22ee78b7d7441bee6a68a4`. No tests were run for this incremental UI change.


### 13 December 2026 implementation update — operations partial state

If the operations snapshot loads but the finding-escalation query is unavailable, the page now keeps the saved case snapshot visible and labels the escalation queue unavailable instead of hiding the whole page or showing an empty queue. Other error paths and full operations workflow remain open. Implemented in code commit `9089fa40d402832c4957567d98c668ad4f3ae4d1`. No tests were run for this incremental UI change.


### 13 December 2026 implementation update — candidate-link partial state

The privileged operations overview now also preserves its case snapshot and any loaded escalation queue when the candidate case-link query is unavailable. It labels the links unavailable rather than displaying an empty list. Combined with the earlier escalation-queue fallback, this handles two independently loaded operations sections; other operations error paths and the full GAB-024–026 workflow remain open. Implemented in code commit `2b7c7976c4917e8a74673b9b68a1cba8d99c4411`. No tests were run for this incremental UI change.


### 13 December 2026 implementation update — candidate scan unavailable state

The bounded owner/admin exact-key candidate scan now has route-specific recovery when its view fails to load. The page says the result is unavailable, not that the scan found no matches, and explains that any repeated-key result remains an unverified lead rather than proof of identity or causality. Implemented in code commit `12ffa1b3b03cbbee50ccebadb92005a4f666cdb0`. No tests were run for this incremental UI change.


### 13 December 2026 implementation update — uncertain case-creation recovery

When a case-creation POST fails before Gabriel can confirm the result, workbench recovery now directs the user to check Investigations before retrying, because a missing response does not prove that no case was created. This recovery guidance was subsequently supplemented by durable payload-bound request-key receipts in schema v55. Implemented in code commit `aa971476a8cdc2bceb6deaa572dce6a7503a9bfb`. No tests were run for this incremental UI change.


### 13 December 2026 implementation update — session-scoped case forms

The case-creation form nonce is now stored per signed-in session rather than in one workbench-wide slot. Submission checks and consumes that nonce under the workbench lock, preventing another member's form from invalidating it and preventing concurrent replay of the same form from creating two cases. Durable request-key idempotency after a lost response was subsequently implemented with schema v55. Implemented in code commit `6b5eb57e07400f89dea17e942b122ce02084ddde`. No tests were run for this incremental UI change.


### 13 December 2026 implementation update — durable case-create idempotency

Case creation validates the random form request ID, stores only its SHA-256 key plus a digest of normalized title and purpose on the created case, and scopes the key by organization and creator. A transaction-scoped advisory lock serializes repeated use. A retry with the same payload returns the original case without another audit event; reuse with different content is denied. Schema v55 adds the digest-pair constraint and unique index, the migration runner includes v55, and the runtime image packages it. The receipt survives process restart without storing the raw request token. Implemented in code commit `dd4f96496794e7ea36ea0ceec47aacac0d99733b`. No tests were run for this incremental change.


### 13 December 2026 implementation follow-up — hash the request token

The schema stores the SHA-256 hash of the form request ID rather than its raw value. The per-request payload digest remains separate and binds the normalized title and purpose. The DB constraint requires exactly 64 lowercase hex characters for both digests. Implemented in code commit `3c3db635951d45edc75821bb5fa50ca76b5446a4`; no tests were run.

### 13 December 2026 implementation update — exported-copy disposition reports

Schema v56 adds tenant-scoped, append-only disposition records for evidence export copies. Owners/admins can record “reported disposed”, “retained”, or “unknown” with a rationale. The form uses an expected revision so concurrent reports cannot silently overwrite one another; every record creates a retention and audit event. The case governance view displays the latest report and its author/time. This is an operator self-report only: Gabriel does not discover, remove, or independently verify files outside its evidence store. Runtime image packaging and migration registration include schema v56. Code commits: schema/migration `5db889df1ab50f001b9c48c1effd57f59faff2a1`, service `d267cf22ebbaf3300de5a4f18195b722209551ff`, workbench `3783c9c7dd7876319642657e66d494e1e5018803`. No tests were run for this increment. CI for the exact implementation head had 15 queued Actions workflows and Vercel pending; none had completed.

### 13 December 2026 implementation update — export disposition revision history

The case governance view now displays up to 100 append-only external-copy reports with export and evidence references, revision, reported state, recorder, timestamp and rationale. Older reports remain retained and appear in the existing audit record; older than the latest 100 are omitted from the bounded page view. Added in service commit `9eb64d587ff785bdc823096ba1ac886fd716b05e` and workbench commit `ed2746db195727e20d3725990ccf5ac6ccefaa4c`. No tests were run for this increment. At code head `ed2746d`, Vercel reports success and the 15 Actions workflows were 14 queued, 1 pending; no workflow had completed.

### 13 December 2026 implementation update — model review worksheet handoff

`python -m gabriel.identity.model_evaluation review-template --corpus CORPUS.json --configuration CONFIG.json --runs RUNS.json` writes blank review records for exact, held-out live-provider runs. Each worksheet binds to the canonical run digest and contains a blank verdict for every claim plus blank reviewer identity, time, rationale, and overall judgments. Fixture runs, mismatched configurations, duplicate cases/generation IDs and malformed claims are rejected. The output is deliberately marked incomplete and never grants production admission. This adds an offline analyst handoff; it does not authenticate reviewer identity or provide the missing database-backed case-workbench review/revision flow. Implemented in code commits `a1751ea6552dd1cf5dbb6db853d2992fd637077d`, `9f4e2ca59bd11784b655911cbfa306fff10595d0`, and `206fd36d0f9a5d95526af62af1dc7ff5102bb30b`. No tests were run for this increment.

### 13 December 2026 implementation update — independent model answer review

The case chat renders saved Hermes report claims, cited evidence, alternatives, contradictions, uncertainty and declared gaps. A standalone case-scoped review page also supports persisted specialist answers. An authenticated analyst, owner or admin other than the answer author can record one verdict per claim plus adequacy judgments for alternatives, contradictions, uncertainty and the overall decision. Revisions bind to the exact answer digest and are append-only; review history shows the reviewer and timestamp. The service verifies the persisted answer receipt, cited source bytes and run/configuration bindings, and rejects fixture answers and requested external actions. Review records do not change answers, establish source truth, authenticate an external reviewer, or qualify a model. Schema v57 is registered and packaged in the runtime image. The specialist review service change is `9efa79e16cfc75a3b6682eddd732f2b7f326f2c1`; the shared case-workbench review route and specialist links are in the current integrated workbench. No tests were run for this increment.
\n### 13 December 2026 implementation update — workbench parse failure\n\nA static parse of the integrated `workbench.py` found an unclosed tuple call in the bounded entity-candidate bundle renderer. The call is corrected in commit `0261388892e670d909bf8391d22547e88724b641`; full-module AST parsing now succeeds. This was an existing candidate defect discovered during the model-review change. At code head `0261388`, Vercel reports success and 15 Actions workflows are queued or pending (14 queued, 1 pending), with none completed. No tests were run.\n

### 13 December 2026 implementation update — shared Hermes and specialist answer review

Independent-member answer review is now available from the case chat for Hermes reports and from a standalone page for persisted specialist answers. Both use the same review ledger, exact answer digest, complete claim and overall judgments, append-only revisions, and author separation. The service checks that the answer and source evidence belong to the case and rejects fixture-origin content and external actions. This adds an in-product review workflow; it does not turn reviews into model qualification or independent acceptance. The standalone page and specialist links were added to the integrated workbench after the earlier source parse correction. No tests were run for this increment.


### 13 December 2026 implementation update — offline evaluation follow-up handoff

`model_evaluation report` now emits a case-bound follow-up item when a held-out result is missing, an independent review is missing, a reviewer rejects a claim or adequacy check, a decision falls outside its expected set, a required visibility gap is omitted, a case exceeds the local budget, or a critical case is not escalated. Critical misses are marked urgent; other items request review. Each result is bound to the run digest and, when present, the review digest. The output is a deterministic offline handoff only: it does not send a notification, create an operational escalation, authorize action or admit a model. Implemented in `912e0952f2640206fbd89737c87aca46efdff9b2`. No tests were run for this increment.


### 13 December 2026 implementation update — local recovery measurements

The installer now includes successful-operation measurements in backup and fresh-restore results: elapsed seconds, PostgreSQL dump bytes, compressed evidence archive bytes, evidence object count, and expanded evidence bytes. The backup manifest format is unchanged, and the backup still excludes the encryption keys. This makes local rehearsal outputs comparable without claiming an RPO/RTO target or full disaster recovery. Failed-operation timing, service-wide outage duration, scale testing and backup retention/deletion remain open. Implemented in `9940e695e5cbdb2f52ca2e346c5461aff4ba2fcf`. Static AST parsing passed; no tests or restore rehearsal were run.


### 13 December 2026 implementation update — model-review recovery guidance

Workbench failures on a standalone model-answer review route now give access-denied guidance that does not imply the answer or review is absent. For an ambiguous retrieval or save, the page directs the reviewer to reopen the answer and inspect its append-only review history before submitting again. It links back to case activity. This UI recovery guidance is now paired with schema v58 request-key idempotency: retrying the same rendered form returns its original revision, while opening a fresh form creates a distinct new review. Implemented in `42904c943b73fba5e29cf59bb760805115107cd5`, migration and registration `9fa4390ec6b21ff9634e4ef7cac61ec5da49d271` and `e8a5fee1b199d023b232298fa3731b00e97ad3fe`, runtime packaging `ca9840dbbd251db016e37b9f0e6a88564a3ca910`, review service `9b9408a2b04c2c4468904e908f5785f5d964ce43`, and form binding `288bfb06bd31af79f51e054210914beff4eff9eb` plus retry guidance `7f5bb69d1de34f8d5be400c1a7346d353e4b643a`. Static AST parsing passed for the full workbench, review service, and migration registry. No tests were run for this increment; GitHub exact-head CI is pending.


### 13 December 2026 implementation update — idempotent model-review submissions

Schema v58 adds an idempotency request ID and payload digest to each review revision, backfills old rows with their immutable row ID, and enforces unique organization/answer/reviewer/request keys. The reviewer form submits a UUID; the service serializes writes on the saved answer, returns the original revision for the same request and payload, and rejects reuse of the request ID with different content. Freshly rendered forms receive fresh request IDs and represent deliberate new revisions. Runtime schema packaging and migration registration are updated. The review page explains that a same-form retry is safe and that a fresh form creates a new revision. No tests were run for this increment; static AST parsing passed for the changed Python modules and GitHub exact-head CI remains pending.


### 13 December 2026 implementation update — qualification input bounds

The Hermes supervisor and 13-specialist offline qualification wrappers now reject non-list, oversized, non-object, missing/non-text generation-ID, duplicate-within-stage, and duplicate-across-stage run inputs before constructing disjoint-generation sets. This closes malformed-input paths that could raise an uncontrolled type error ahead of the core evaluator; it does not admit configurations or replace held-out evidence. Implemented in `95a347964238ab0c51d8bb2c247b0679c3b35d42` and `ac01a69c16f3102b7a3071a62298e1d779bce88d`. Static AST parsing passed for both files; no tests were run.


### 13 December 2026 implementation update — reviewed-answer concerns route to human triage

When the latest independent model-answer review marks a claim unsupported or rates alternatives, contradictions, uncertainty or the overall decision inadequate, the answer page now displays a link to the case’s human triage form. The copy explicitly says the review does not declare an incident, assign urgency, or trigger an action. This routes a human concern to the existing triage workflow; it does not automatically create an escalation or resolve staffed response. Implemented in `62a7a02d3d9bd935b7a3b9149c40cc05adee6d84`. Static AST parsing passed; no tests were run.


### 13 December 2026 implementation update — inert query syntax preview

The search-draft view now shows a local syntax result for recognizable Sigma, KQL, SPL and EQL text against the documented canonical-event subset. Unrecognized formats are marked unsupported; a valid subset result is not vendor or engine compatibility. The query remains encrypted and is never executed or sent to a console. Implemented in `95ec4a683c7d0aa44acba32340efeaa11576b2a4` and `bfcb8dac280130870f2a52ea2c4cec8d5fff0460`. Static AST parsing passed for the changed service and UI modules; no tests were run.


### 13 December 2026 implementation update — offline follow-up idempotency key

Offline model-evaluation follow-ups now include a deterministic `follow_up_id` bound to the corpus, configuration, run and review digests plus the follow-up case, priority, reasons and per-case run/review digests. A later local importer can deduplicate retries using this key. The item is still an offline report row: it is not persisted to Gabriel’s accountable review queue and does not notify or escalate. Implemented in code commit `43a084c11df3148ca71748c8e4ecc75a68b19a3c`. Static Python AST parsing passed; no tests were run.


### 13 December 2026 implementation update — accountable offline evaluation follow-up queue

Schema v59 adds tenant-bound queue entries linked to a Gabriel case, with immutable evaluator artifact digests, stable follow-up IDs, explicit mapping rationale, separate active owner/admin reviewer, and a single auditable reviewed/dismissed decision. The importer verifies the follow-up digest, serializes organization-wide capacity accounting, caps pending entries at 500 per organization, returns an existing item for an exact retry, and rejects conflicting reuse. The workbench provides the owner/admin import flow and reviewer action; it marks all source data as operator-supplied and unverified. The code source is `3ffdedf113e06090a3f60c84747d2761b60e5a7b`; static AST parsing passed for `model_evaluation.py`, the queue service module, the migration registry, and the changed route block. No tests were run. At this source head all 15 Actions workflows were queued and Vercel succeeded; no Actions workflow completed. The audit update itself creates a new docs-only head requiring its own checks.


### 13 December 2026 implementation update — reviewer reassignment recovery

The integrated migration records each assignment in schema 60. Earlier schema 59 installs retain the initial review assignment. An owner/admin may reassign a pending item to a different active owner/admin with a rationale; the service checks the expected assignment revision and serializes reassignment with decisions. The inbox shows whether the assigned member is active and provides the recovery control. No notification is emitted. The earlier queue service and workbench were introduced in `f8f2b4801d23f1cb7b401c95b36c872736e4d90c`; static AST parsing passed for the queue module and route block; no tests were run. At that exact source head 15 Actions workflows were queued and Vercel succeeded; none completed. This audit refresh itself creates a new docs-only head needing fresh checks.


### 13 December 2026 implementation update — model follow-up recovery guidance

The offline evaluation queue now has specific access-denied and uncertain-result guidance. Members are told that access failure does not establish that a follow-up is absent; the workbench directs them to reload the queue and audit, and explains the stable import and same-form decision/reassignment retry behavior. Code commit `ba8332dccfc1d650a94127e6b7a1d0a0ae7f1fbc`. Static AST parsing passed for the entire recovery-guidance function and the follow-up route block; no tests were run. At that exact code head, 14 Actions workflows were queued and one pending; Vercel succeeded; none completed. This audit refresh creates a new documentation head requiring its own checks.
