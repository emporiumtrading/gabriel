# Gabriel production release gates

Gabriel is not yet accepted for production. Software tests, generated-data screenshots and a funded key do not establish defensive decision quality or real-console compatibility. The owner-approved [pilot decisions](GABRIEL_PILOT_DECISIONS.md) remain the release scope; this checklist does not silently reduce it.

## Engineering evidence

PRs [90](https://github.com/emporiumtrading/redamon/pull/90) and [91](https://github.com/emporiumtrading/redamon/pull/91) merge role-bound open-source tools/skills and the actual UI/action gallery. Required Hermes supervision, shared budgets, preflight, durable child bindings and private Docker packaging merged in [92](https://github.com/emporiumtrading/redamon/pull/92) after all fifteen workflows passed, including native x86/ARM, browser/console labs, actual HTTPS installation, upgrade and fresh-project recovery.

[93](https://github.com/emporiumtrading/redamon/pull/93) adds immutable performance-test cases and database-enforced learning isolation. Its fourteen workflows passed, including 1,204 component, 49 runtime and 21 foundation checks on each architecture. [94](https://github.com/emporiumtrading/redamon/pull/94) adds approved typed historical context to all twelve specialist roles; see [the reviewed-memory contract](GABRIEL_REVIEWED_AI_MEMORY.md). Automatic browser learning proposals remain untyped review candidates and are excluded from AI context. This does not establish complete continuous learning or dashboard autonomy.

[95](https://github.com/emporiumtrading/redamon/pull/95) historically exported twenty-six authored compatibility requests for fourteen configurations. Current draft #180 expands the proposed packet to twenty-eight requests covering fifteen configurations (thirteen specialists plus two Hermes stages), with the same single-use runner and offline fault-injection boundary. Export and tests make zero provider calls. No dispatch is approved by either artifact; a future operator authorization must bind its exact request-set hash and scope. A compatibility result does not provide independent quality qualification, native Hermes SDK evidence, or production admission. The future [TryHackMe performance protocol](GABRIEL_PERFORMANCE_TESTING.md) remains separate from those release gates.

The upstream all-purpose Hermes image failed the high-severity scan threshold. The minimal text-supervisor profile passed with zero high/critical findings; medium findings still require release review. Every release must retain the actual image ID, pinned bases/source, dependency lock, SBOM, vulnerability report and exact tested source. Scan the final deployed image with the existing high-severity threshold.

## Live AI qualification

There are fifteen exact candidate configurations: Hermes planning, Hermes reporting and thirteen specialist roles. The CI artifact `gabriel-qualification-configurations-<runner>` records their current runtime hashes and the tested checkout. It contains no provider key, customer evidence or inference result. Run these entry points inside the checked Gabriel image/container, never on the host. Export the configuration identities without inference:

```bash
python -m gabriel.identity.hermes_qualification --configurations
```

For both supervisor stages, provide a submission object with `model`, `runtime_configuration_digest`, `corpus`, `runs`, `reviews` and `planning_labels`. Reporting uses `planning_labels: null`. Planning uses a local sidecar keyed by every held-out case ID; each entry contains `input_sha256`, `eligible_roles` and `expected_roles`. The expected list is unique, limited to four roles and a subset of the eligible catalog. Seal these labels before model execution and keep them out of model input packets. Retain their digest with the independent review record.

```bash
python -m gabriel.identity.hermes_qualification --submissions /private/qualification/supervisor.json
```

Planning requires an exact match to the independently adjudicated assignment set. Unknown, irrelevant, omitted or duplicate assignments fail. Reporting still prohibits requested actions. Original run and human-review hashes are preserved; no response is edited to remove requested roles or make it pass. Fixture-origin answers remain failures. All existing corpus coverage, family/split separation, claim/reasoning review, recall, false-escalation, critical-case, gap and cost gates remain in effect.

The specialist qualification entry point remains `specialist_qualification.evaluate_agents`; all thirteen current specialist configurations and separate real tool-loop/console evidence are required. A supervisor pass cannot qualify its children. The common evaluator requires at least sixty disjoint families, at least thirty development, ten validation and twenty held-out cases, including attack/benign/visibility coverage and critical attacks. Existing authored fixtures are not an independently sealed held-out set.

Concrete remaining evidence: authorized/licensed artifacts with verified hashes and rights; independently sealed labels; qualified analyst review of the actual original model answers and assignments; exact provider/route, privacy, cost and configuration provenance. A software evaluator cannot authenticate the reviewer or establish source truth. Both evaluation entry points return `production_admission: false`; reviewed release promotion is a separate step. Do not populate the production registry from fixtures or a connectivity test.

## Integrated deployment acceptance

Use the owner's Apple Silicon/Docker Desktop host with the checked images and separately retained keys. Record actual Mac certificate trust, extension pairing, selected-tab scope, visible capture/privacy, Stop/logout/revocation, source drift, spending exhaustion and restart behavior. Repeat the supported consumer-browser/OS and guest-VM matrix before advertising those combinations. Linux ARM CI does not substitute for Mac or Windows UAT.

Exercise Wazuh and DFIR-IRIS under authorized lab accounts, with human-only login. Record versioned read/navigation semantics, account/target binding, missing/partial/stale visibility and UI drift. The current Hermes case path requires typed facts bound to current captures; it does not establish autonomous understanding of arbitrary dashboards or indefinite unattended monitoring. Close that implementation/acceptance gap before promising the broader product requirement.

The release owner must record retention/hold/purge settings, protected key custody, trusted TLS, measured CPU/RAM/disk and workload/cost behavior, backup restoration, recovery objectives and a tested rollback procedure. Define the operator, analyst reviewer, UAT owner and escalation contact. The existing backed-up forward rebuild and same-source restore are useful evidence; they do not establish a signed release rollback or measured disaster recovery.



## Production organization identity and MFA · implementation gap

The current deployment has local organization accounts and one active analyst principal per workbench. It does not implement production SSO, MFA enforcement, independent concurrent workbench sessions, or organization-wide identity lifecycle. Do not treat pilot accounts as the production team identity requirement.

Proposed production authentication contract (OIDC authorization code with PKCE; a SAML adapter would be a separately reviewed integration):

- Production mode fails closed unless an organization has an allowlisted issuer, client ID, exact redirect URI, trusted TLS endpoints, and an explicit MFA claim policy. Production mode never falls back to local passwords when the identity provider is unavailable.
- Bind a login transaction to one-time, expiring, hashed state, nonce, and PKCE verifier values. Require same-origin initiation, exact callback URI matching, and replay denial. Discover issuer metadata only for the preconfigured issuer; do not accept arbitrary issuer URLs from a browser request.
- Validate ID-token signature with the issuer's current JWKS and an explicit algorithm allowlist; require exact issuer, audience (and authorized party where applicable), expiry, not-before, nonce, and verified identity claims. JWKS rotation must not weaken validation. Provider tokens are discarded after exchange and are never used as Gabriel session tokens.
- Require MFA using an owner-reviewed, provider-specific allowlist of authentication-context or authentication-method values. Missing, ambiguous, or unsupported MFA evidence denies sign-in. A federated email claim never creates a privileged role. Map a stable (issuer, subject) pair to a pre-provisioned organization membership; invitations and role changes require an owner/admin workflow with audit.
- Issue a separate random opaque Gabriel session, with server-side expiry, revocation and audit. Each analyst can hold an independent session. Disabling an account, changing a role, or removing a membership revokes affected sessions immediately. Preserve tenant-scoped data boundaries and require recent reauthentication for identity-policy changes.
- Define organization-owned recovery before deployment: IdP outage procedure, owner recovery, lost MFA factor handling, and emergency access. There is no email-only reset or silent local-password fallback. Recovery must be audited and must not bypass the organization's MFA decision.

Required automated evidence before production pilot: valid signature and claims; wrong issuer/audience/authorized party; expired/not-yet-valid token; nonce/state mismatch and replay; PKCE mismatch; JWKS key rotation; absent/unrecognized MFA claim; identity-provider outage without password fallback; subject collision across tenants; unprovisioned subject; concurrent sessions; immediate session revocation after disable/role change; tenant isolation; and audited owner recovery. Run the same suite against the final production image and its exact source.

Required external acceptance after implementation: an organization owner configures the real IdP and MFA policy; an independent identity/security reviewer verifies claim mapping, recovery and revocation; analysts verify concurrent sessions and account administration; the release owner records incident and recovery contacts. Until the code and these records exist, WB-019 remains open.

External containment/remediation stays disabled until each action has its own exact target/parameter authorization, verification and recovery acceptance. Local drafts and AI agreement do not authorize those effects.
