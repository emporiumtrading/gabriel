# Gabriel Analyst Workbench — Product Requirements Document

**Version:** 0.1
**Date:** December 5, 2026
**Status:** Draft for product and engineering review
**Product:** Gabriel — The Defender
**Scope:** Analyst workbench, browser connection, case investigation, specialist activity, and readiness visibility

## 1. Executive summary

Gabriel currently has a case-centered workbench with case, evidence, audit, spending, provider-key, specialist, memory, and investigation views. It also has case-level **Chat with Gabriel** and **Live activity** pages. The browser extension and HTTPS gateway exist as separate components, but the local Docker installation does not start the gateway and the workbench does not offer an integrated tab-connection flow. Model dispatch is also gated; saving a provider key does not qualify or activate a model.

This PRD defines the product work needed to make those capabilities understandable and usable as one analyst workflow. An analyst should be able to select a case, connect an approved browser tab through a clear guided pairing flow, inspect preflight results, approve a bounded investigation, watch Gabriel’s supervisor and specialists work, review evidence-linked results, and stop the work at any point. Readiness, coverage gaps, uncertainty, and unavailable capabilities must be visible in the UI.

This PRD does not claim that browser pairing, production model inference, vendor-console support, or production operations are already complete. Each requires its own implementation and acceptance evidence.

## 2. Problem statement

Analysts currently encounter separate product surfaces and incomplete activation paths:

- The workbench shows browser health, but does not connect the current tab to a case.
- Tab pairing requires a separate extension and operator-run gateway workflow, including CLI-generated bootstrap material.
- Case chat and live activity screens can be visible even when no model is admitted to answer.
- Specialist roles and activity are not yet presented as a single end-to-end, truthfully instrumented investigation experience.
- The workbench lacks a complete operational overview for prioritization, escalation, approvals, and cross-case correlation.
- Local installation and CI success can be mistaken for end-to-end Mac, browser, model, or real-console acceptance.

The product must make these limits explicit and close the most important user-flow gaps without weakening consent, tenant isolation, evidence provenance, or the default-deny posture.

## 3. Product vision and outcomes

Gabriel is an evidence-led assistant for defensive analysts. It helps a small security team understand selected security-console views, organize evidence, coordinate specialist analysis, and communicate findings with human review.

### Product outcomes

1. An analyst can understand system readiness and connect an approved browser tab to the correct case without CLI or JSON-file handling.
2. Gabriel visibly reports what it is doing, what each specialist is doing, what evidence supports the work, and where coverage is incomplete.
3. Chat responses and investigation results remain evidence-linked, reviewable, and clearly labeled as unreviewed until an analyst accepts or corrects them.
4. No provider call, page sharing, navigation, or consequential action occurs without the required configuration, scope, and user approval.
5. The product communicates verified versus unverified readiness accurately, including platform-specific acceptance.

### Success measures

- At least 95% successful browser pairing in the supported Chrome/Brave test matrix, with failures reported in actionable language.
- A first-time analyst can reach the connected-tab preflight state without running shell commands or handling raw bootstrap files.
- Every displayed specialist state corresponds to a persisted run state; no placeholder state is presented as live work.
- All model dispatch attempts fail closed unless the exact model, route, key state, budget, privacy projection, and production admission checks pass.
- Stop and revocation behavior is exercised in browser and backend tests, including during a pending operation.
- The PRD’s release gates are met on the exact source and image handed to the analyst; Mac acceptance is recorded separately from Linux CI.

## 4. Users and roles

| Role | Primary needs | Authority |
| --- | --- | --- |
| Owner / administrator | Configure users, keys, budgets, integration readiness, and organization policy | Administrative configuration; no automatic external response authority |
| Analyst | Connect an approved source, investigate cases, review evidence, use chat, stop work | Case-scoped read/investigation workflows and explicit approvals |
| Viewer / reviewer | Inspect permitted case status, evidence metadata, and reports | Read-only access; no key, sharing, or execution controls |
| Gabriel supervisor | Plan bounded work and coordinate specialists | Orchestration only; actions limited by approved scope and policy |
| Specialist | Produce a bounded, typed analysis for its assigned role | No independent scope expansion or external side effects |

The first local Docker installation is single-active-workbench. Production multi-user concurrency, SSO, and MFA are separate release capabilities and must not be implied by the basic Team members page.

## 5. Current baseline and status

The following status is a working baseline from the repository’s workbench, browser-client, AI-readiness, installation, and requirement-status documentation. It is not a claim of Mac UAT.

| Capability | Current state | Product treatment |
| --- | --- | --- |
| Cases, case creation, case details | Implemented in the workbench | Preserve and improve navigation and empty/error states |
| Evidence links, custody/timeline, metadata report | Implemented with bounded/partial semantics | Keep provenance and coverage limits visible |
| Browser health | Implemented as status/history view | Do not present it as a tab-connection control |
| Browser extension and gateway | Separate components; case-scoped connection/code flow exists, but extension and gateway bootstrap remain manual | Complete integrated pairing/lifecycle and accept real Chrome/Brave tab journeys |
| Case Chat and Live activity | Screens and persisted run state are implemented | Make readiness and run state truthful; verify end-to-end in supported browsers |
| Specialist roster | Draft PR #180 defines the canonical thirteen specialist roles; supervisor remains the orchestration layer. Six malware/memory metadata skills are implemented unqualified across the stack. | Display persisted state for the approved roster; qualify each role/model/skill independently and complete exact-head acceptance |
| Provider keys and spending controls | Basic screens and encrypted-key/budget mechanisms exist | A saved key must not be represented as model readiness or qualification |
| Model inference | Exact production configuration remains unadmitted | Show a clear blocked state; make no provider request until qualification and admission pass |
| Real-console adapters | Production adapter registry is not admitted | Report “not supported/verified” per console; do not imply vendor coverage |
| Operations prioritization and escalation | Operations overview, review inbox, triage/escalation, and planning-only response proposals exist with bounded semantics | Complete end-to-end acceptance for priorities, stale/empty states, evidence/reviewer attribution, and escalation outcomes |
| Cross-case correlation | Case comparison and provenance-based candidate associations exist; current evidence does not establish causal linkage or universally verified entity identity | Validate verified-match, candidate-match, no-match, and tenant-isolation behavior across cases |
| Mac/browser acceptance | Not established by Linux CI | Require operator UAT on the target Mac and exact image |

## 6. Product principles and safety boundaries

1. **Evidence before conclusion.** Each finding links to its source evidence, collection time, source scope, confidence, and limitations.
2. **Human intent before collection.** The analyst selects the case, tab, account label, observation scope, and sharing approval.
3. **Read-only investigation by default.** Navigation is bounded to approved read-only destinations. No console sign-in, form submission, configuration change, remediation, or response action is autonomous.
4. **Fail closed.** Missing consent, revoked sessions, unknown dispatch outcomes, unqualified models, unsupported routes, or incomplete evidence block the dependent operation.
5. **No silent capability claims.** A key is not model qualification; a heartbeat is not proof of current visibility; a screenshot is not complete page coverage; CI is not Mac UAT.
6. **Make stop immediate and visible.** Local work stops immediately; the interface reports whether server-side revocation was confirmed or remains pending.
7. **Separate confidence, urgency, exposure, and compliance.** One must not be used as a proxy for another.
8. **Treat browser text as untrusted evidence.** Page instructions cannot change system policy or grant authority.

## 7. Target user journeys

### 7.1 First-run readiness

1. Analyst signs in and selects or creates a case.
2. A readiness panel shows workbench health, browser extension availability, gateway state, session validity, provider/model state, budget, and supported browser status.
3. Each blocked item gives a plain-language reason and an appropriate next step.
4. The interface distinguishes **ready**, **needs setup**, **blocked by policy**, **not supported**, and **not verified**.

### 7.2 Connect a browser tab to a case

1. From case detail or case chat, analyst selects **Connect a browser tab**.
2. Workbench explains the browser permission request and directs the analyst to the Gabriel extension action. The browser may require a user gesture to grant access to the selected tab.
3. The analyst selects the active Chrome/Brave tab and supplies a non-secret account label. Gabriel never receives the analyst’s console credentials.
4. The extension submits browser context to a one-time, case-bound pairing flow. The workbench provisions the task and short-lived lease server-side; operators do not copy JSON files or run CLI bootstrap commands for normal local use.
5. The analyst reviews the detected browser, tab, host, account label, case, permitted scope, expiry, and data-sharing choices before confirming.
6. The workbench runs preflight and displays pass/fail results, unsupported content types, and coverage limits.
7. The connection appears on the case and in Browser health with a truthful connected, paused, stale, revoked, or disconnected state.

**Browser-platform constraint:** A normal web page cannot silently inspect or select arbitrary browser tabs. The product must use an extension-mediated user gesture and explicit browser permissions. The workbench should make this understandable rather than imply invisible takeover.

### 7.3 Bounded investigation and live activity

1. Analyst chooses a specific investigation objective and evidence scope.
2. Gabriel preflights case state, tab/document identity, lease, task limits, consent, model admission, provider key state, privacy projection, and budget.
3. The analyst approves the operation. If any preflight item fails, no dispatch or collection occurs.
4. Live activity shows the supervisor’s stages and each specialist’s actual persisted state: queued, working, completed, blocked, skipped with reason, failed, or awaiting analyst review.
5. The analyst can pause or stop. Stop revokes local authority immediately and reports server revocation status.
6. Chat and activity link to saved reports and evidence. Model-generated answers remain marked **unreviewed** until an analyst reviews them.

### 7.4 Review, handoff, and recovery

1. Analyst reviews the source evidence, chain/custody metadata, coverage, and generated report.
2. Analyst may accept, correct, reject, or escalate a finding, with the evidence and rationale retained in audit history.
3. Expired or disconnected tabs require a fresh connection and consent; the UI does not silently resume capture.
4. Uncertain provider or evidence outcomes go to a receipt/reconciliation state. Gabriel does not blindly resend.

## 8. Functional requirements

Priorities: **P0** required for an integrated analyst test; **P1** needed for a dependable pilot; **P2** later production capability.

### P0 — Integrated case and browser workflow

| ID | Requirement | Acceptance criteria |
| --- | --- | --- |
| WB-001 | Add a clear **Connect a browser tab** entry point on each case and case Chat page. | A first-time user can find it without opening Browser health or reading developer docs. The action is case-scoped. |
| WB-002 | Integrate the extension pairing and local gateway lifecycle with the workbench. | Normal analyst flow does not require CLI commands, token-file handling, manual JSON exchange, or a separately started gateway process. Any browser permission still requires the browser’s explicit user gesture. |
| WB-003 | Bind each connection to one organization, user, case, task, tab, document, account label, and expiry. | Backend rejects cross-tenant, cross-case, stale-document, replayed-ticket, expired, revoked, or mismatched requests. Pairing ticket is one-use and short-lived; general session token never reaches the extension. |
| WB-004 | Provide a preflight screen before observation or investigation. | Shows identity, case, source, read-only scope, expiry, model/provider readiness, budget, consent, and coverage limitations. Failed preflight is fail-closed and explains why. |
| WB-005 | Add explicit consent for page observation and separate consent for minimized AI analysis. | Consent is scoped, recorded, revocable, and auditable. No consent is inferred from adding an API key or opening a console tab. |
| WB-006 | Show live activity from persisted state for the supervisor and every specialist. | State changes correspond to server records, are time-stamped, show blocked/skipped reasons, and never display fabricated progress. |
| WB-007 | Connect the case chat and activity views to the same case/run/evidence identifiers. | A chat turn appears in activity; completed reports and specialist evidence are linked from both views; refresh preserves current run context. |
| WB-008 | Add Pause, Resume, and Stop controls with clear authority state. | Pause blocks new capture; resume rechecks live scope and requires appropriate consent; Stop immediately clears local authority and requests server revocation; unconfirmed revocation is visible. |
| WB-009 | Display model readiness separately from key presence. | Show exact blocked reason: no key, key not validated, provider route unavailable, model not qualified/admitted, budget limit, or ready. No model call occurs unless all required checks pass. |
| WB-010 | Create a clear unsupported/not-verified state for real console integrations. | Workbench identifies supported/tested browser and adapter versions. It does not label a vendor “connected” because a page happened to be open. |
| WB-011 | Publish the canonical versioned specialist roster. | Approved implementation candidate in draft PR #180 defines thirteen specialist roles, including Malware, Memory & Exploit Analysis; the supervisor remains an orchestration layer. Keep independent model-route qualification and operator acceptance separate. |

### P1 — Analyst operations and evidence review

| ID | Requirement | Acceptance criteria |
| --- | --- | --- |
| WB-012 | Add an operations overview for active cases and runs. | Shows priority, exposure, confidence, status, last update, source freshness, and owner as distinct fields; empty and stale states are explicit. |
| WB-013 | Add triage, escalation, and approval inbox workflows. | Analysts can review pending approvals and escalations with source evidence, scope, proposed next step, and accountable reviewer. No external action is executed by approval UI in this phase. |
| WB-014 | Add cross-case correlation with provenance. | Correlated entities cite source receipts and distinguish verified match, candidate match, and no match; no causal conclusion is inferred from linkage alone. |
| WB-015 | Improve evidence/report history with pagination, filters, and bounded export. | Exports disclose omitted records and coverage; preserve source IDs, timestamps, custody, uncertainty, and access audit. Never export raw secrets by default. |
| WB-016 | Add a unified model/provider readiness and spending explanation. | Explain budget reservation, cost holds, provider validation, and admission state without implying a key is an active model. |
| WB-017 | Add in-context help and recovery guidance. | The user can learn how to connect, interpret coverage, recover a stale tab, inspect a receipt, and obtain support from the current page. |
| WB-018 | Complete team workflow for local pilot roles. | Owner can create/disable analyst and viewer accounts with clear role boundaries; account switching and single-active-session behavior are explained. |

### P2 — Production operations

| ID | Requirement | Acceptance criteria |
| --- | --- | --- |
| WB-019 | Support production multi-user sessions and organization identity controls. | SSO/MFA, concurrent analyst sessions, session revocation, role administration, and recovery are reviewed and accepted. |
| WB-020 | Add configurable reporting, retention, and organization-level views. | Policies are explicit, auditable, tested against backup/restore and deletion, and do not silently broaden access. |
| WB-021 | Add real-console integration registry and compatibility lifecycle. | Each adapter has explicit owner/version, permissions, supported pages, negative tests, drift handling, and rollback. Default registry remains empty until accepted. |
| WB-022 | Add external response/remediation workflows only as a separately approved product phase. | Any action has typed proposal, evidence, human approval, bounded target, idempotency/receipt, and recovery; no action becomes autonomous by default. |

## 9. Specialist collaboration requirements

- Canonical role names, descriptions, inputs, outputs, evidence requirements, limits, and dependencies are versioned.
- The case activity view lists the full approved roster, including roles that did not run, with a clear reason such as out of scope, unavailable, or not delegated.
- The supervisor may assign work but is not shown as an extra specialist unless a distinct role with its own contract is approved.
- Cross-specialist synthesis cites source evidence and specialist results, records disagreement, and abstains when evidence is insufficient.
- Specialist outputs are not incident confirmations; analyst review remains required.
- A specialist must not receive more case evidence or authority than its task requires.

## 10. Workbench information architecture

### Global navigation

- **Cases** — case queue, priority/owner/status, create case.
- **Operations** — active runs, escalations, approvals, and stale/blocked work.
- **Browser connections** — current and historical connections, health, consent, expiry, and stop controls.
- **Specialists** — role roster, qualification/readiness, and recent persisted activity.
- **AI readiness & spending** — provider key state, qualification, admission, budget, reservations, and pause controls.
- **Evidence & reports** — search and review with provenance, custody, and bounded exports.
- **Audit** — user actions, consent, connection, dispatch, review, and administrative events.
- **Team** — members, roles, and local/production session limitations.
- **Settings** — retention, integrations, organization profile, and security controls as implemented.

### Case workspace

Each case should have a consistent tab set:

1. **Overview** — case context, priority, exposure, confidence, owner, and source freshness.
2. **Chat with Gabriel** — case-scoped question/answer and explicit provider-export consent.
3. **Live activity** — supervisor stages and all specialist states.
4. **Sources** — connected browser tabs, coverage, heartbeat, permission, and disconnect state.
5. **Evidence** — source-linked artifacts, custody, and review actions.
6. **Correlations** — case-local and cross-case links, clearly labeled by evidence strength.
7. **Approvals** — pending analyst decisions and escalation records.
8. **History** — paginated audit/run/report history and recovery receipts.

Pages without implemented backing services must be marked unavailable/roadmap and must not be presented as functional controls.

## 11. Data and status model

Use explicit, machine-backed states. Minimum connection states: `not_connected`, `pairing`, `connected`, `preflight_blocked`, `paused`, `stale`, `revoking`, `disconnected`, `revocation_unconfirmed`, and `expired`.

Minimum run states: `queued`, `preflight`, `running`, `waiting_for_analyst`, `blocked`, `completed_unreviewed`, `reviewed`, `stopped`, `failed`, and `outcome_unknown`.

For every visible status, the UI must show:

- Last verified time and source of the status.
- Case, tab, document, account label, lease/task scope, and expiry where applicable.
- What action is currently permitted and what is blocked.
- Coverage and known gaps; browser sleep or page navigation must not appear as uninterrupted monitoring.
- Whether data was locally previewed, shared, stored as encrypted evidence, sent to a provider, or not sent.

## 12. Security, privacy, and safety requirements

- Keep the workbench, gateway, extension, database, evidence store, and provider egress on explicitly separated trust boundaries.
- The extension receives a short-lived scoped peer credential only; it never receives the general identity session token or provider key.
- Pairing codes are cryptographically random, one-use, short-lived, bound to the current case/task/context, and stored only as a digest where possible.
- The gateway accepts only the exact extension origin, expected HTTPS host, bounded methods/routes/body, and approved context.
- Browser permission is selected-tab only. No broad browsing/history/cookie/debugger/native-messaging permissions.
- Page text remains untrusted. No page content can override instructions or authorize a tool/action.
- Privacy preview and redaction occur before sharing. Sensitive text patterns block sharing; uncertain capture outcomes require receipt lookup, not blind resend.
- Model requests use a minimized typed projection; raw page text, credentials, URLs, and unrelated case data are excluded by default.
- Provider key presence, funding, validation, route, model qualification, production admission, and spending authorization are distinct states.
- No production model egress unless the exact configuration passes independent evaluation and explicit admission.
- All connection, consent, collection, provider-dispatch, review, stop, and administrative changes are auditable.
- All transport uses verified TLS. No HTTP fallback, disabled certificate validation, or broad CORS.
- Authorization and tenant predicates remain server-side for every request; hidden UI controls are not security controls.
- Stop, expiry, revocation, session loss, audit failure, and uncertain outcomes fail closed.

## 13. Accessibility and usability

- Full keyboard operation, visible focus, semantic headings/landmarks, form labels, and accessible status announcements.
- Live activity updates must not steal focus or cause screen-reader announcement floods; provide pause/refresh controls.
- Do not rely on color alone for severity, readiness, or specialist state.
- Provide plain-language error messages, plus a details panel with diagnostic codes that do not expose credentials or sensitive page data.
- Support responsive desktop layouts and minimum contrast requirements.
- Use consistent terms: “browser tab,” “case,” “evidence,” “specialist,” “supervisor,” “model readiness,” and “provider key.”

## 14. Performance and reliability targets

- Workbench static navigation and ordinary page render: p95 under 2 seconds on the target Mac after containers are healthy.
- Pairing status and preflight: p95 under 5 seconds, excluding user permission prompts and external console page loading.
- Live activity freshness: changes appear within 5 seconds while the workbench is active; display the last refresh time and allow manual refresh.
- The UI must remain usable when one specialist fails, one provider is unavailable, or a browser connection becomes stale.
- One active local workbench session is acceptable for the local pilot only; production concurrency targets must be set before production design approval.
- Resource use must be measured on the user’s Apple Silicon Mac with 18 GB RAM; Linux CI results are not a substitute.

## 15. Out of scope for this PRD’s first integrated pilot

- Autonomous external actions, configuration changes, account changes, incident containment, or remediation.
- User/password entry or console sign-in on behalf of the analyst.
- Arbitrary crawling, cross-origin navigation, or unbounded page capture.
- Claiming production detection accuracy from synthetic or authored examples.
- Treating model-generated content as a confirmed incident or expert decision.
- Enabling provider egress merely because a key was added.
- Publishing a browser extension to a public store before distribution, review, and update controls are accepted.

## 16. Testing and acceptance plan

### Engineering checks

- Unit tests for workbench route authorization, state transitions, consent validation, pairing tickets, and failure messages.
- Integration tests with real PostgreSQL for case/task/lease binding, revocation, expiry, audit, receipt recovery, tenant isolation, and restore.
- Extension/gateway protocol tests for wrong origin/host, replay, concurrency, malformed messages, stale tab/document, missing permission, and certificate failure.
- Browser automation in Chrome for Testing and Brave for the whole case-to-tab-to-preflight-to-stop flow, not only generated pages or isolated extension controls.
- Mac Docker acceptance on Apple Silicon using the exact merged source/image: install, initialize, open, connect tab, run preflight, exercise allowed and denied flows, stop, restart, and recover.
- Accessibility checks for keyboard navigation, screen reader status, focus, contrast, and responsive layout.
- Security review of the in-workbench pairing API, credential lifecycle, CORS/Origin rules, gateway process lifecycle, extension permissions, and provider boundary.

### Analyst UAT scenarios

1. New user reaches a case and finds Connect browser tab without outside instructions.
2. Pairing a supported HTTPS tab creates a case-bound connection; wrong case, tab, document, account, or expired ticket is denied.
3. The analyst can see the preflight reason for each blocked capability.
4. With model admission absent, Chat reports that inference is disabled and sends no provider request.
5. With an approved test configuration, Chat creates a persisted run and Live activity reflects actual state and evidence.
6. Pause, Stop, revoke, disconnect, tab close, browser sleep, and process restart produce accurate stale/expired/revoked states.
7. Page injection, secret-like content, and unapproved sharing do not reach the gateway/provider.
8. A failed specialist does not erase successful results or show invented completion.
9. Evidence, report, and correlation links preserve source IDs, timestamps, custody, and limitations.
10. The installation is tested on the supported Mac/browser combination and results are recorded with exact source/image/browser versions.

No capability is labeled **accepted** until its exact-source evidence, environment, artifacts, outcomes, and reviewer are recorded.

## 17. Delivery phases

### Phase 0 — Correct status and unblock current testing

- Correct documentation and UI labels so browser health is not confused with pairing.
- Provide an explicit current-state message in the workbench: tab pairing requires the separate extension/gateway workflow; model inference is gated.
- Record the current Mac installation outcome and any preparation failure without deleting user state.

### Phase 1 — Integrated browser connection (P0)

- Design and implement secure workbench-to-extension pairing and local gateway lifecycle.
- Add case-scoped connection CTA, browser permission flow, consent, preflight, status, pause, and stop.
- Remove CLI/JSON bootstrap from normal analyst flow while retaining an operator recovery path.
- Validate extension-origin and local TLS behavior on Chrome/Brave for Mac.

### Phase 2 — Truthful integrated investigation (P0/P1)

- Unify Chat, Live activity, evidence, specialist state, and model readiness.
- Roster decision resolved in draft PR #180: canonical roster is thirteen, including the Malware, Memory & Exploit Analysis specialist for approved case-bound artifact metadata. Model admission remains separately gated by independent route qualification.
- Make no-model/no-egress and partial coverage states clear and testable.

### Phase 3 — Analyst operations (P1)

- Add operations overview, prioritization, approvals/escalations, correlation, history filters, pagination, and safe exports.
- Complete accessibility and user onboarding.

### Phase 4 — Production controls (P2)

- Multi-user identity, SSO/MFA, accepted integrations, production telemetry/operations, retention and recovery governance, and separately approved response workflows.

Each phase requires a separate acceptance decision; completion of one phase does not imply completion of later phases.

## 18. Dependencies, risks, and open decisions

| Item | Current understanding | Decision/owner |
| --- | --- | --- |
| Browser pairing architecture | Extension requires a browser user gesture; existing gateway bootstrap is CLI-driven and outside the local workbench | Engineering/security design review |
| Gateway lifecycle | Local installer currently starts the workbench, not the browser gateway | Decide in-process versus supervised local service/container; must support safe stop/restart/recovery |
| Browser support | Chrome/Brave generated Linux journeys have evidence; Mac consumer browser acceptance remains open | Record exact supported browser/version matrix |
| Model admission | Production model configuration remains unadmitted | Independent evaluation and owner approval before egress |
| Real-console adapters | Production adapter registry remains empty | Select pilot console(s), read-only scope, test environment, and owners |
| Specialist count | Canonical roster is thirteen roles; Gabriel supervisor remains orchestration, not a specialist | Approved implementation candidate in stacked PR #180; verify full exact-head matrix, then retain independent model qualification and operator acceptance as open gates |
| Production identity | Local test deployment is single-active-workbench | Set production user/session/concurrency model separately |
| Data retention/export | Bounded current behavior; full retention and exports remain open | Define retention, audit, backup, and legal requirements |
| Mac installation failure | Latest user run showed generic `prepare` denial; root cause not yet established | Capture sanitized diagnostics and fix before asking for another destructive reset |

## 19. Weekly project reporting cadence

Provide a weekly update during implementation containing:

- **Completed:** merged work and exact verification evidence.
- **In progress:** active PRs and owner.
- **Blocked:** decision, dependency, or test environment needed.
- **Risks:** security, usability, compatibility, or schedule changes.
- **Next update:** specific deliverables and target date.
- **Testing status:** separate unit, CI, browser, Mac Docker, model, and real-console acceptance states.

Never report “ready,” “complete,” or “accepted” without naming the scope and the evidence that supports it.

## 20. Source references

- [Analyst workbench guide](https://github.com/emporiumtrading/gabriel/blob/master/docs/readmes/README.GABRIEL_WORKBENCH.md)
- [Browser client and gateway guide](https://github.com/emporiumtrading/gabriel/blob/master/docs/readmes/README.GABRIEL_BROWSER_CLIENT.md)
- [Private Docker test installation guide](https://github.com/emporiumtrading/gabriel/blob/master/docs/readmes/GABRIEL_TEST_INSTALLATION.md)
- [Browser AI readiness guide](https://github.com/emporiumtrading/gabriel/blob/master/docs/readmes/GABRIEL_BROWSER_AI_DETECTION.md)
- [Requirement reconciliation](https://github.com/emporiumtrading/gabriel/blob/master/docs/readmes/GABRIEL_REQUIREMENT_STATUS.md)

These references describe current implementation and known limits; their presence is not evidence that the full PRD is accepted.
