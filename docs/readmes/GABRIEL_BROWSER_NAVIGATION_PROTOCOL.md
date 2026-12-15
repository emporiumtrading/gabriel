# Browser navigation transition protocol

This document describes the PostgreSQL-backed navigation authority used by the
current browser client. The backend records and validates bounded transitions;
it does not authenticate to an external console and does not expose a general
browser-driving primitive. The production generated-console contract catalog
`browser_navigation.CONTRACTS` remains empty. The only generated-console client
adapter is test-only; production images do not admit it.

## Authority and read-only destinations

The original signed-in Gabriel operator may grant an active paired observation
lease one immutable navigation grant, an exact same-origin destination list of
at most 20 HTTPS URLs, and bounded moves. Manual navigation is limited to 20
moves; a scheduled lease can approve at most 1000. The operator-reviewed list
uses `operator-reviewed-pages-v1`. Scheduled discovery uses
`operator-discovered-readonly-v1` and may add visible same-origin links found
during review. Neither the model nor page content can register a contract,
extend the original lease, human session, task, case, installation or tab
scope, or exceed its move limit.

Read-only destinations are checked before authority is recorded or used.
Gabriel rejects common action/configuration/authentication words in the path,
query or fragment, repeated encoded variants, dangerous query-control keys and
overlong query sets. It navigates by exact browser URL, never by page-supplied
executable instructions, arbitrary form submission, script, click tool,
sign-in, Commit or Apply operation. Recognized secret-bearing keys and exact action/method/operation control keys
are outside the admitted read-only scope. These checks are conservative routing
controls, not proof that every unsafe action shape is impossible or that a
destination is vendor-supported.

## Transition transaction

Each move has an immutable preparation intent with a 30-second maximum lifetime.
Preparation records authority and the previous context but performs no external
action. Evidence intake is blocked while any intent remains unresolved, even
after its deadline. No automatic repeat or inference of a successful move is
permitted. An unresolved outcome requires stopping and pairing again.

Completion accepts a strict browser-supplied context claim. Only the exact
granted URL and document ID may change. Receipt, one-time database commit,
lease context transition and audit event share one transaction. Application
credentials cannot directly update the lease URL/document or insert a commit.
Replaying a completed move returns its historical receipt without rewinding the
current page. Grants and moves are serialized with existing tenant locks.

These remain browser claims. Keeping the same account label is not proof of the
actual external console account or session. No telemetry, vendor compatibility
or attack-detection quality claim follows from a navigation receipt.

## Client integration and coverage

The packaged extension can display an assigned destination plan, require a
separate operator approval for navigation and automatic sharing, execute the
bounded tour in the originally paired tab, and complete each move through this
protocol. It checks the current tab/document and declared account label before
capture. Redirects, account changes, permission removal, expiry, Stop or an
uncertain outcome stop further work. Hidden navigation, frames, unloaded rows,
script-only controls and covered content remain visibility gaps.

The gateway updates its context only from a committed receipt linked to its
original configuration anchor and the current reviewed authority. Stale captures
are denied; Disconnect remains available after withdrawal or a missing receipt.
Process restart invalidates the original bootstrap rather than resuming
authority automatically.

## Verification status and remaining work

PostgreSQL integration tests cover bounded transitions, concurrent replay,
stale-page denial, unresolved/expired outcomes, audit rollback, authority,
immutable scope, database privileges and migration behavior. Packaged Chrome
and Brave generated-console journeys exercise client integration, including
consent denials, fresh document bindings, wrong-account denial, redirects and
Stop. These generated tests do not qualify a vendor adapter.

Vendor-agnostic operator-reviewed and discovery navigation exist only within
the read-only limits above. Real Palo Alto navigation, pagination, filters and
vendor semantics require a reviewed adapter, console-version evidence and
end-to-end acceptance. There is no arbitrary Playwright/CDP port or
general-purpose click tool exposed to a model.
