# Gabriel build audit

**Audit code baseline:** draft PR [#192](https://github.com/emporiumtrading/gabriel/pull/192), branch `codex/gabriel-final-integrated`, head `6cb0c963a5f6546d97cd74cfb4e8220d4a4dc99d`. The 15 required GitHub Actions workflows for this exact head are all queued; no CI pass is claimed. It includes encrypted inert case search drafts, corrected migration fixtures, concurrent quota protection, route-specific recovery, administrator-reviewed exact-byte overlap candidates, a server-relative age field for supplied snapshots while freshness remains unassessed, independent local team sessions, and opt-in OIDC authorization-code/PKCE with stable issuer+subject membership mapping. OIDC settings can now be configured and checked offline through the private installer, and owners can link pre-provisioned local members during a local-login setup phase before enabling OIDC-only sign-in. Live IdP, MFA claim policy, managed owner recovery and independent security review remain acceptance gaps. This audit checks code and docs against the December 5 Workbench PRD and `PRD_GABRIEL_DEFENDER.md`.

## Verdict

**No. Not every PRD requirement is built into Gabriel yet.** The candidate has a usable local, operator-run case workbench with browser capture, evidence records, persisted activity, specialist scaffolding, local administration, governance and proposal-review components. Several PRD items exist only as bounded pilot implementations. Others are deliberately disabled or not implemented. A passing CI matrix means the coded checks passed; it does not turn an empty adapter registry or unqualified model into a supported capability.

Expanded recovery guidance covers case actions and local account, provider-key, MCP, and operations pages. Integration assertions cover key case routes and administration/review routes. The exact-head workflow matrix must finish before CI can validate this source. Results from earlier code heads do not certify this source.

## What an analyst can do today

- **Start a local private installation.** Prepare the Docker project, create its first owner, and start the workbench. The install generates separate database credentials, encryption keys and local TLS material. The first account is local to that installation.
- **Create and manage local accounts.** An owner/admin can create or disable analyst and viewer accounts. This is local pilot account management. Team members can sign in independently and disconnect without ending another member’s session. Owners/admins can reset analyst/viewer passwords; this revokes that member’s old sessions, and they sign in again with the new password. This remains local account management, not production team SSO.
- **Open and organize investigations.** Create a case, inspect its persisted case details, timeline, evidence metadata and custody record. The workbench uses the real PostgreSQL case store, not fabricated incident counts.
- **Connect one chosen browser tab to a case.** Install the browser extension separately, select the tab, pair it with the case, inspect the read-only scope and approve a capture. Page capture and sharing to AI have separate approval gates. Use Stop or cancel to revoke future access. The security-console login stays human-operated.
- **Review evidence.** Search and filter a case’s evidence inventory, move through bounded pages, inspect custody, and request evidence content explicitly when the role allows it. Sanitized exports omit identifying and sensitive fields; detailed metadata export is role limited.
- **Ask Gabriel about case evidence, when an AI route is available.** Chat submits a supervised case run only after explicit AI-sharing consent and readiness checks. Live activity shows persisted supervisor/specialist states and linked evidence. A model answer is an unreviewed assessment until a human reviews its sources and limitations. Current production model admission is empty, so do not assume chat inference is enabled in the normal private installation.
- **Inspect operations and handoffs.** Review the local operations overview, case assignments, triage judgments, escalations and the review inbox. These records do not cause an action in a vendor console.
- **Save local search ideas.** Save bounded, case-scoped search drafts encrypted inside Gabriel. Analysts see their own drafts; owners/admins can review all. Drafts are inert and cannot be sent to a console or executed.
- **Review response plans.** An analyst can submit a bounded, evidence-linked plan. A distinct owner/admin can accept it for planning or decline it. Acceptance is only a review decision; no containment or remediation request is sent.
- **Check browser, AI and audit state.** The workbench exposes browser/source health, AI spending/readiness, audit activity, local provider-key pages, specialist views, memory controls, and reports/history. These screens report what the installation has recorded; they do not imply a live source, qualified model, verified detection, or production integration.
- **Back up, restore or rebuild locally.** The installer has operator-led backup, same-source restore to a fresh target, and forward rebuild workflows. Original encryption keys must be protected separately. The restore rehearsal is bounded and is not a full disaster-recovery service.

### Specialist views

Gabriel currently presents thirteen specialist areas. They are role-bound analyst/supervisor views with local bounded skill implementations; that is not proof that an AI model has been qualified for the role or that every real source tool is connected.

1. **Telemetry health:** identify missing or stale visibility and collection failures.
3. **Alert triage:** review alert context and plausible benign explanations.
4. **Incident scoping:** map supported entities and timelines while keeping unknown scope visible.
5. **Threat intelligence:** review supplied matches, attribution and limits.
6. **Threat hunting:** choose one of five versioned local playbooks and review its bounded patterns against an already supplied case event snapshot. Runs cap at 256 events and 32 source records, include benign alternatives and evidence links, and perform no console queries, model calls or actions. Live connector searches, proactive scheduling, human approval and effectiveness evaluation remain open.
7. **DFIR evidence:** review supplied integrity and custody assertions.
8. **Detection engineering:** review expected and unexpected detector test outcomes.
9. **Exposure and vulnerability:** consider reachability, mitigation and exposure priority.
10. **Identity and access:** review authentication and authorization changes.
11. **Cloud and supply chain:** review configuration and component findings.
12. **Response and remediation:** analyze dependencies and recovery readiness; no action executes.
13. **Recovery and learning:** review recovery checks and proposed lessons.
14. **Malware, memory and exploit analysis:** bounded integrity, custody and metadata review of approved artifacts; it does not authorize exploit activity.

All 260 catalog skills (20 per role) have bounded local implementations. None is independently qualified or admitted to production. The supervisor orchestrates work; it is not a fourteenth specialist.

### Typical case workflow

**Owner prepares the local installation → analyst creates a case → analyst selects and pairs one browser tab → analyst reviews scope and approves a read-only capture → Gabriel stores a source-linked evidence receipt → analyst reviews evidence/custody and coverage → analyst may request a bounded supervised run after AI readiness and a separate sharing approval → analyst follows persisted supervisor/specialist activity → reviewer checks claims, alternatives and cited evidence → analyst records an escalation, handoff or planning-only response proposal → owner/admin reviews the proposal → no external console action occurs.**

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
4. **Install the browser extension separately.** In a case, choose **Connect a browser tab**, follow the pairing instructions, select a tab, review scope, then approve the preview/capture. Manual extension installation and extension-ID entry remain part of setup.
5. **Add a team member if needed.** Owner/admin uses **Team members** to create an analyst or viewer with a local username and password. The member opens **Switch account** in the workbench and signs in; sessions remain independent. Disabling a member revokes that member’s sessions.
6. **Treat AI keys as credentials, not activation.** Store an approved key through the workbench’s key flow, but do not expect inference merely because a key is present. Provider egress, billing checks and exact model/role qualification are separate gates. `--ai-egress` explicitly selects the provider-capable overlay where that pilot path is approved.
7. **Use `status` and `stop` deliberately.** `status` reports service health, not detection quality. `stop` closes the workbench, revokes its session and stops PostgreSQL while retaining volumes. Re-open after stop/restart with a fresh login/claim.
8. **Protect recovery material.** Back up the evidence/provider encryption keys separately. Restore only to a new prepared project using the same source/image and matching original keys; do not restore over an existing database or evidence volume.

The installation is not a hosted multi-user service. Its app/database network is private and does not have admitted provider egress by default. Local CA and service certificates need operator renewal. The installer’s bounded restore limits are documented; larger deployments need scaled recovery support. Do not run inherited offensive-stack installation commands.

## Workbench PRD audit (WB-001–WB-022)

| Requirement | Build status in PR #192 at `6cb0c963a5f6546d97cd74cfb4e8220d4a4dc99d` |
| --- | --- |
| WB-001 case-scoped connect action | Implemented in the case workflow. |
| WB-002 integrated pairing/gateway | Implemented for the pilot; extension installation/ID entry and bootstrap still require manual operator steps. |
| WB-003 scope and expiry | Built locally. One-use short-lived tickets and leases bind organization/member/case/task, extension origin, browser, tab, document, account label and expiry. Backend denies stale context/document, replay, expiry/revocation and authority/scope mismatch; the human session token never reaches the extension. The integration suite now tests each context field mismatch. Browser suspension/crash and full operator/browser acceptance remain. |
| WB-004 preflight | Partial. The HTTPS chat preflight now displays signed-in role, open case, verified source-byte check, chosen model/provider/key scope, selected tab ID/case/task/account label, read-only permission and expiry, exact daily/monthly/per-investigation budgets and current use, separate AI consent requirement, and partial/unverified coverage. Technical blockers still prevent dispatch. A preflight before browser observation and full loading/blocked/expiry/revocation state coverage remain. |
| WB-005 consent | Partial. Capture consent and separate AI-sharing controls exist; full persisted withdrawal, cross-case and browser matrix acceptance remains. |
| WB-006 persisted live activity | Implemented locally and covered by CI. Human acceptance of refresh, interrupted, failed and blocked states remains. |
| WB-007 shared case/run/evidence links | Implemented in persisted records and views; full end-to-end link and refresh acceptance remains. |
| WB-008 Pause/Resume/Stop | Implemented locally; OS sleep, browser crash, authority-loss and ambiguous revocation need acceptance. |
| WB-009 readiness vs key presence | Implemented locally; no production model route is admitted. |
| WB-010 truthful console support | Implemented fail-closed. The production adapter registry is empty. |
| WB-011 specialist roster | Implemented as 13 roles; 260 bounded skills exist but remain unqualified. |
| WB-012 operations overview | Implemented locally with distinct priority, exposure, confidence, owner and freshness values. Owners/admins now see a bounded list of current manually recorded case-link candidates beside the queue. Routine batching, urgent escalation and remaining state coverage need implementation/acceptance. |
| WB-013 triage/escalation/review | Partial. Local review, escalation and proposal inbox exist. Timed escalation policy, notifications/operational staffing and broader accountable workflow remain incomplete. |
| WB-014 cross-case association | Partial. Admins can review human-recorded associations, exact-byte overlaps and current candidate links in the operations view. These links are unverified leads, not entity matches; automated entity normalization and cross-source correlation remain unimplemented. |
| WB-015 search/pagination/export | Mostly implemented locally. Search and cursor pagination plus bounded/sanitized exports exist. Complete cross-role/API/CLI access audit and immutable report-snapshot decision remain. |
| WB-016 provider/spending explanation | Implemented locally. Real billing reconciliation and admitted-route behavior remain. |
| WB-017 contextual recovery | Partial. Guidance covers browser health and console compatibility, including heartbeat, capture, permission and expiry limits and safe case-scoped re-pairing; OIDC and local sign-in, including callback/MFA/member-mapping next steps without exposing claims; plans, specialist runs, evidence, memory, governance, triage, case associations, reports, search drafts, response proposals, environment profiles, team-member changes, provider keys, MCP connections and operations/review pages. Stale-tab, cross-view, receipt and support paths still need complete coverage and acceptance. |
| WB-018 local analyst/viewer administration | Implemented for local pilot accounts: separate concurrent sessions, independent disconnect, and owner/admin password reset for analyst/viewer accounts with old-session revocation. This is not shared production identity. |
| WB-019 production identity | Built for opt-in local installation: OIDC authorization-code/PKCE, one-time state and nonce, issuer+subject mapping to pre-provisioned members, OIDC-only sign-in, member link/unlink, and session revocation. The installer supports offline settings validation/storage and local member linking. Live IdP/MFA behavior, managed owner recovery, and independent identity/security review remain acceptance gaps. |
| WB-020 retention/backup governance | Partial. Local retention revisions, holds and primary-store disposition controls exist. Deletion verification across backups/exports, organization-wide reporting and governed disaster recovery remain. |
| WB-021 real-console registry | Partial. Versioned compatibility packet structure and generated Wazuh/DFIR-IRIS labs exist; production registry stays empty until real, authorized, independently reviewed read-only semantics, drift and rollback are accepted. |
| WB-022 response proposals | Implemented as planning/review only. No external dispatch, execution, effect reconciliation or recovery adapter exists; execution is a separate governed phase. |

## Full remaining implementation/release work, excluding only Mac UAT

### Required code/product work

1. **Browser lifecycle completion (WB-002/004/005/008):** WB-003 scope binding now has code and mismatch-matrix coverage; the HTTPS chat preflight now reports selected tab IDs, scope, expiry, daily/monthly/investigation budget and usage, chosen model/provider, consent requirement and coverage limits. Still complete manual extension install/bootstrap, a preflight before browser observation, readiness across every stale/blocked/expired/disconnected state, persisted consent withdrawal/cross-case behavior, and browser suspension/crash/authority-loss acceptance.

2. **Production team identity (GAB-003/004, WB-019):** code provides OIDC authorization-code/PKCE, bounded callback parsing, one-time browser-bound state, nonce, verified issuer/subject mapping to pre-provisioned memberships, OIDC-mode local-password denial, session issuance and unlink-triggered revocation. The installer supports offline configuration checks and local member linking. Routed lifecycle test coverage still needs completion. Real IdP claims/MFA, owner recovery, and independent identity/security review are acceptance gaps; no live federation run has been performed.
3. **Complete the Environment and Control Profile (GAB-020):** Gabriel displays age for a supplied historical snapshot and derives bounded asset/identity facts from checked typed bytes after explicit content permission. It now lists each supplied evidence source with ownership, coverage, authority, freshness, effectiveness, discrepancy review and recovery dependencies marked unknown or unassessed. This makes gaps visible but supplies none of the missing facts. Reviewed source-specific values, control configuration, corrections, recovery links and an organization-wide profile remain.
4. **Proactive, bounded hunts (GAB-021, GAB-030):** a bounded local run now selects one of five versioned playbooks over the case’s supplied typed event snapshot, limited to 256 events and 32 evidence records. It preserves benign alternatives and records selected rules, snapshot time/digest, references and clear unqualified status; it performs no connector query, model call or action. Still needed: permitted existing-source queries, proactive triggering, stop-on-source/budget-missing behavior, distinct owner/reviewer approval, effectiveness evaluation and urgent escalation.
5. **Real-console support (GAB-013/014/016/017/043, WB-010/021):** implement reviewed, versioned read-only adapters for explicitly supported pages and existing searches. Add bounded typed navigation/search, source/account/page coverage and drift behavior. Until accepted, keep the registry empty and describe consoles as unsupported/unverified.
6. **Assessment quality and model admission (GAB-023/027/028/029/033):** no exact model/provider route is admitted. Seal an independent held-out evaluation set; qualify each of 15 configurations (13 specialist roles plus 2 Hermes stages) separately; verify real tool loops, evidence citations, benign alternatives, partial visibility, abstention, disagreement, privacy, cost and failure behavior. The 260 skill implementations are not independent quality results. Add/verify production promotion and rollback controls.
7. **Complete specialist evidence/tool coverage:** verify each role’s tools against real authorized source data, missing/partial visibility and unsafe input; resolve the difference between deterministic local assessment kernels and model-backed specialist capability. Enable only qualified role/configuration pairs.
8. **Operations workflow completion (GAB-024/025/026, WB-012/013):** separate priority, exposure, confidence, owner and freshness fields are shown; owner/admin operations now surfaces bounded human-recorded case-link candidates as unverified leads. Routine batching, urgent escalation, accountable review, assignment/reassignment policy, full loading/empty/partial/error/denied/disconnected states and consistent compliance mapping remain.
9. **Provenance-based correlation (GAB-022, WB-014):** implement/qualify entity normalization across sources and cases, preserve match confidence and provenance, and never infer causation from a link alone. The new exact-byte overlap list verifies duplicate content only; it does not identify a shared entity. Manual association and analyst-selected indicator comparison are not automated correlation.
10. **Evidence/report governance (WB-015):** finish role/API/CLI access audits for exports, explicit omitted-record coverage, retention integration, and decide whether immutable report snapshots are required. Current history records report-generation events, not saved versions.
11. **Retention and recovery governance (GAB-008, WB-020/039/041):** organization policy for retention, legal hold, deletion and exports that covers backups and key lifecycle; quiesce future external writers; implement measured RPO/RTO and scaled restore. Current same-source restore rehearsal has strict size/count limits and is not disaster recovery.
12. **Threat and learning safety (GAB-031/032/044):** independently evaluate hostile evidence and prompt injection, source integrity, privacy minimization and fallback equivalence; prove memory expiry/correction/forget semantics across encrypted backups and AI reuse. Local controls/evaluators are not adversarial acceptance.
13. **Integrations and detection changes (GAB-034/035):** admit each optional connector only with version, owner, license, narrow credentials, health and upgrade tests. A case-bound detection proposal and distinct planning review are implemented. A narrow offline canonical-event parser checks Sigma/KQL/SPL/EQL syntax; it does not check vendor compatibility or engine behavior. Authorized test-console verification, deployment verification and isolation remain unimplemented.
14. **External response execution (GAB-036/037/038):** if in scope for a later governed phase, add separately authorized exact-target dispatch, distinct requester/approver/executor, idempotency, stop-at-dispatch, uncertain-outcome reconciliation, independent verification and recovery. Today’s proposal workflow does not execute actions.
15. **Operations/release hardening (GAB-001/002/005/019/039/040/041/042/045):** complete inherited entry-point disposition and default-deny review across all interfaces; finish signed source/image provenance, SBOM/lock and final-image scanning, dependency digest pinning, managed TLS/key rotation, distribution/upgrade/rollback, Windows support decision, measured capacity/load/cost and provider billing reconciliation. The 15 required CI workflows do not cover every production proof.
16. **Project audit/reporting hygiene:** keep the PR body and requirement inventory aligned with the current #192 candidate, exact-head CI, and present implementation gaps. Map each claim to evidence from the same exact source/image.

### Remaining original-PRD details to keep visible

- **GAB-001/002/003/005/006/007/008:** finish the full inherited entry-point inventory and disposition; prove default-deny behavior across every UI/API/MCP/worker/specialist path; close tenant/membership checks on all streams, caches, graph and exports; make every mutation depend on durable audit admission; keep PostgreSQL authoritative with a rebuildable graph; verify lineage/source times/parser versions/completeness/redaction/custody; and cover migrations, restore, external writers and uncertain external effects. The current pilot proves important local slices, not this complete system-wide contract.
- **GAB-011/012/018/019:** independently test redaction and hostile pages, extension sender/schema/token boundaries, service-worker suspension/reconnect and no-blind-retry behavior; complete signed/package provenance, permission-change review, revocation and managed upgrade recovery. The generated browser lab is not the entire browser/OS adversarial matrix.
- **GAB-015:** encrypted inert local search drafts are implemented in Gabriel’s case workspace. Search drafts remain inert. Case-bound detection proposals capture a hypothesis, benign alternative, test plan and evidence custody references; a distinct owner/admin may accept for planning or decline. A narrow offline canonical-event syntax check covers Sigma/KQL/SPL/EQL; free-form queries and vendor/engine compatibility are not validated. Nothing is sent to a third-party console or deployed. Response-plan review is separate.
- **GAB-026:** audit every operations, report and assessment screen to keep incident urgency, exposure, evidence confidence and compliance mapping as separate, sourced values; existing distinct fields on selected views do not prove full-screen consistency.
- **GAB-046:** the authored fictional corpus and software evaluator are not an independently sealed held-out evaluation. Obtain rights/hash verification, seal the expected labels before model runs, have qualified analysts review original outputs, and report quality/cost/coverage gaps on the required disjoint families. No exact route or role can be admitted from fixture tests or CI alone.

### Human/independent gates other than Mac testing

- Independent identity/security review and organization owner configuration of the actual IdP/MFA and recovery policy.
- Authorized owner and independent reviewer acceptance for each real-console adapter/version, including negative tests and rollback.
- Independent analyst review of original model answers on sealed/licensed held-out data; route/skill admission is per exact configuration.
- Security/privacy/hostile-input review, signed build provenance, measured load/cost and a successful release rollback drill.