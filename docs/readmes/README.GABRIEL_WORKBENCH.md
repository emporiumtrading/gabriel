# Gabriel analyst workbench

Implements the first C06 browser screens using actual Gabriel PostgreSQL cases, reports and encrypted evidence. New case submission persists a real case and redirects to its detail. Detail shows evidence links, custody, a timeline with separate clock bases, partial browser observations and a metadata-report download. Analysts can explicitly acquire pasted evidence and use the reviewed local case-closure, legal-hold and primary-object purge workflows. Evidence content requires an explicit form submission and the existing content-reading role/audit/integrity checks. There are no fabricated counts, incident conclusions or disconnected dashboard widgets.

## Run

Use the identity image with its existing application DSN, evidence keyring and evidence volume. The operator authenticates to Gabriel using the existing identity CLI and keeps that general session token private. Prepare a new private directory for each workbench process:

```bash
python -m gabriel.identity.workbench_cli prepare --token-file /operator/human-session --endpoint https://localhost:8444 --directory /operator/new-workbench
python -m gabriel.identity.workbench_cli serve --configuration /operator/new-workbench/workbench.json --certificate /operator/server.pem --key /operator/server.key --bind 127.0.0.1:8444
```

Open the approved endpoint's `/claim` page and enter the ticket from the private `claim.json`. The certificate must be trusted by the browser. Ticket entry is Gabriel authentication; external security-console sign-in remains human-only. The ticket is single use and expires sixty seconds after process startup. The resulting browser cookie grants access only to this workbench and remains valid for the browser session while that workbench process is running. It is Secure/HttpOnly/SameSite=Strict and never contains the general Gabriel session token. Current original account/session/membership checks still govern every request. Viewer access is metadata-only. Disconnect, a new `open` or a workbench restart revokes local workbench access. The cookie is browser-session scoped, but the server cannot prove or enforce browser closure; use Disconnect when certainty is required. The original Gabriel session remains available for its other approved tasks.

Configuration, general session and plaintext ticket are private operator files. A new exclusive start marker prevents restarting a bootstrap to regain its ticket/cookie authority. Restart or expiry requires fresh preparation. One process supports one original operator/session and one browser claim, one worker and bounded requests. Most requests serialize under its process lock; selected slow AI/provider/tool form posts run outside that lock after the shared rate check so Stop, logout and other pages stay responsive. A second engineer prepares a separate process/endpoint. Remote exposure, production SSO/MFA, managed multi-user availability and accepted deployment/retention policy remain later operational work.

## Local pilot account management

In **Team members**, an owner or administrator can create an analyst or viewer, disable one of those accounts, or re-enable it. These controls cannot change roles or manage an owner or administrator. A confirmed disable revokes the member’s current Gabriel sessions and issued service grants, blocks new sign-in and leaves saved case records in place. Re-enabling the membership requires fresh sign-in; it does not restore revoked sessions or grants. Reach the local administrator for password recovery using the [identity CLI](README.GABRIEL_IDENTITY.md).

To switch accounts, disconnect the browser workbench and end its current process. Sign in as the other account using the identity CLI and prepare and claim a new workbench using that account’s session. Browser disconnect alone does not revoke the CLI session; use identity logout to revoke it. This is one workbench claim per process, not shared user switching or production team sign-in.

## Implemented controls and UAT inventory

Human UAT is NOT_RUN. Matching-image network tests and generated-console native-browser checks must be recorded at their exact source before component verification is claimed.

| Page/control | Actual operation | Required failure behavior |
| --- | --- | --- |
| `/claim` ticket / Connect | Single-use scoped cookie after live session and audit admission | Wrong/replayed/expired ticket, unavailable audit or reused process bootstrap denies access |
| Team scope | Current organization UUID and role on authenticated screens | Revocation/logout and foreign case IDs deny subsequent reads |
| `/cases` queue | Up to 100 most recently created real tenant cases | Empty state or explicit service/access error; no synthetic incident scores |
| `/cases/new` title / Create | Audited PostgreSQL case creation, fresh one-use form nonce, redirect to detail | Viewer, CSRF, duplicate submission, unknown fields or invalid title denied; uncertain database outcome asks for queue inspection |
| Case detail | Existing evidence metadata, typed timeline and partial browser observations | Bounded report overflow/corrupt custody deny instead of omitting entries silently |
| Download metadata report | Authenticated audited JSON snapshot/checksum | No artifact body, object path, encryption key ID or general credential disclosed |
| Evidence custody | Validated custody sequence and storage state | Foreign/unlinked artifact denied; source authenticity remains unverified |
| Acquire evidence | Explicit pasted-text consent, durable ingestion key, optional parent, encrypted storage and custody | Viewer, CSRF, unknown/extra fields, invalid time/parent or conflicting replay denied; content remains unverified |
| Case closure | Proposal, submission, distinct review decision and execution against live exact digest/policy/custody state | Wrong digest, self-approval when required, stale evidence/policy/session, viewer or expired consent denied; evidence is retained |
| Case governance holds | Owner/admin legal-hold placement and distinct-admin release with exact digest | Self-release, wrong digest, missing confirmation or non-admin access denied; holds do not prove preservation of external copies |
| Evidence purge | Proposal, distinct approval, preparation, execution, cancellation, abort and absence reconciliation for one encrypted primary object | Open case, active hold, unresolved export, retention floor, wrong digest, store/context drift or reappearing ciphertext denied; metadata/custody/backups/external copies are not erased |
| `/sources` browser health | Individually sampled current session/task/authority and heartbeat checks for up to 32 recent lease records | Pending, disconnected, expired/authority loss and heartbeat gaps stay explicit; recent heartbeat does not establish live page visibility |
| `/audit` activity | Up to 200 actual tenant audit events, ordered by server time/ID | Viewer denied; actor/target identifiers never substitute for a complete audit archive; omitted older records disclosed |
| `/spending` controls | Real UTC monthly/daily used-or-reserved amounts and unresolved slots; owner/admin can inspect local claim state, lower allowances or pause reservations. Unverified billing requires operator reconciliation outside the workbench | Invalid amounts, higher-than-ceiling allowances, viewer/analyst writes, stale access, CSRF or wrong Origin deny; claimed unknown costs remain held. Models/transport remain inactive; billing is operator-attested |
| View evidence content | Explicit POST, live content role, actual decryption/integrity and audit | GET, viewer, CSRF, purged/corrupt object or audit failure denied; hostile HTML rendered as text |
| Disconnect workbench | Clear local cookie/authority, audit session handoff | Existing browser cookie cannot access cases afterward |

Authenticated use slides the human session's one-hour idle expiry forward; an already expired, revoked or inactive-user session is never revived. The workbench cookie lasts for the browser session and the local process, while explicit disconnect clears it. The service enforces native TLS, exact Host/POST Origin, duplicate-field rejection, no proxy forwarding, no cross-site/same-site fetch context, bounded bodies/responses and 120 requests/minute/process. Responses use no-store, strict CSP with hashed static CSS, framing denial, same-origin resource policy and no external scripts/assets. Forms expose CSRF values plus operation-specific one-use request keys or exact reviewed digests; PostgreSQL service methods remain the authorization and audit authority. Creating another form replaces the previous create nonce; after an uncertain create outcome, inspect the queue before obtaining a new form.

## Loop and remaining work

Scope: partial GAB-003/005/006/007/022/025/026/038/040. Owner: implementation agent; independent reviewer and analyst UAT owner unassigned. Baseline: `af6e335f72b8f617e81c369606f3a962b2e47e30`, schema 12. This update adds schema v35 for persisted supervised chat and activity. Status: IMPLEMENTED_UNVERIFIED until hosted checks are recorded. Hypothesis: real browser forms can create and inspect persisted tenant cases while preserving existing identity/content controls. Verification includes actual native TLS/PostgreSQL negative tests, full identity/runtime/foundation regression and Chrome for Testing/Brave workbench journeys with generated-only screenshots.

Each case exposes **Chat with Gabriel** and **Live activity**. A chat turn requires explicit provider-export consent and passes readiness checks before any model call. The supervised run is queued in the background; the activity page refreshes from persisted run state and lists all thirteen specialist roles, identifying which were delegated and which were out of scope. Gabriel's supervisor remains an orchestration layer outside the specialist roster. Results remain unreviewed model assessments until an analyst reviews their cited evidence.

Live activity now presents a bounded, searchable run history with cursor navigation. Search matches the analyst username, model, or displayed run state; pages contain up to thirty-two runs. Live updates only refresh the currently displayed page, and a newly created run appears after a page refresh. Cursors are bound to the selected case and tenant.

Rollback removes the workbench module/launcher from the image, stops its processes and discards their scoped cookies/tickets. Existing cases/evidence remain accessible through the prior CLI. No external effect, vendor login or response operation is implemented. Production sign-in and shared team administration, prioritized operations, correlation/graph, control profile, proposal/memory/model screens, historical pagination/export, real console workflows, independent review and staging/post-release UAT remain open in the PRD.


## Governed response plans

On an open case, analysts can submit a response plan with a bounded operation kind, exact target reference, rationale, expected outcome, prerequisites, dependencies, rollback and verification steps, and current ready case evidence. Each submission is idempotent and expires after 30 minutes in the workbench. Owners and administrators can inspect the plan and accept it for planning or decline it; they cannot review their own submission. Acceptance records only that a human reviewed the plan. It does not send a request to an endpoint, account, indicator feed, cloud resource, or service. The proposal's evidence digest, context and custody head must remain current at review time.

## Evidence inventory search and pagination

The case **Browse and filter evidence records** view searches the current case's evidence identifiers, stored source types, and source labels using bounded literal matching. It does not show source labels or load evidence text. Status filters and cursor links preserve the search scope; the workbench limits each page to twenty records. Viewers can download only the sanitized case report; analyst, owner, and administrator roles can also download detailed metadata that includes source labels. Sanitized export is an explicit case snapshot and omits titles, labels, organization and personal identifiers, evidence contents, and storage internals. Review its limitations before sharing.

## Report generation history

Case detail links to a searchable, cursor-paginated view of `case.report_generated` audit events. The view is case-scoped and searches the actor identifier only. It records when the workbench generated a report snapshot; it does not retain immutable copies or support regenerating a past snapshot. Each download creates a current snapshot, so report history must not be described as version history.

The tenant **Audit activity** screen uses fifty-row cursor pages and bounded literal search over event names, actor IDs and target IDs. Cursors are checked against the current tenant; viewers cannot open audit history. These rows contain audit metadata only.
