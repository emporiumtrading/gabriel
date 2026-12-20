# WB-019 — Production sign-in decision and acceptance plan

**Local OIDC implementation available. Production acceptance pending.** The optional sign-in path supports PKCE and explicit MFA policy. The synthetic issuer tests cover approval, refusal, claim minimization and state reuse. Live identity-provider registration, recovery policy and independent sign-off are outstanding.

## Recommended design

- Keep the loopback pilot separate. Add an explicitly chosen, organization-scoped federated sign-in mode for the production web workbench. Start with one administrator-approved OpenID Connect provider and a maintained relying-party library, not hand-written token validation or arbitrary user-supplied providers. Use authorization code with PKCE and an exact registered HTTPS callback. Keep provider credentials and tokens server-side and out of case, browser extension, model, and telemetry payloads.
- Confirm the relying party's configured issuer and client, signature, audience, expiration, and request binding. Never infer the tenant from an email suffix. Link an explicitly invited, active local member to the tenant's configured issuer and stable subject. Do not auto-link by email or automatically grant roles based on identity-provider claims. Case authorization remains a local check; successful sign-in does not grant browser consent, specialist or provider access, or a response action.
- The organization selects an authentication assurance policy with its identity provider. Require the agreed MFA assurance and freshness for privileged access; document and verify the provider-specific assurance semantics. Missing or unsupported assurance must not pass. Do not claim a NIST assurance level or introduce home-grown MFA based on the design alone.
- Keep each person's sessions separate. Approve application idle/absolute limits and the elapsed-time target for revocation after provider-side disablement. The application must be able to revoke its own sessions immediately on local disablement or sign-out. Do not present app sign-out as provider-wide sign-out. Re-enabling an account must not revive sessions, browser claims, consent or queued grants.
- Keep recovery off the normal sign-in path: no automatic local-password fallback when the identity provider is unavailable. Approve a separately controlled emergency process with two custodians, time-limited access, audit, access review and a dry run. Do not enable an external provider or production recovery account simply to complete testing.

## Decisions before connecting a pilot identity provider

| Decision | Evidence to record |
| --- | --- |
| Tenant and provider | Named owner; non-production tenant, exact issuer and callback, configuration custodian, and approved test accounts. |
| Assurance and session policy | MFA levels and freshness by role, accepted provider signal, session lifetimes, logout scope, and provider-to-application disablement target. |
| Provisioning and recovery | Invite/link and offboarding owners, privileged role review, outage and recovery runbook, two custodians and rollback owner. |
| Audit and personal data | Retention and access reviewers, redaction rules, and proof that credentials, tokens, and raw provider claims are not recorded in user artifacts. |

## Minimum release evidence

1. **Sign-in:** Independent operator and identity administrator verify successful access for the intended invited member. The relying party rejects a different tenant or issuer, invalid or expired assertion, missing MFA assurance, and an unknown or no-longer-active member. Use only an approved non-production configuration and generated fixtures for failure cases.
2. **Concurrent people:** Two distinct analysts use isolated browsers and assigned cases. A connected read-only tab and evidence receipt cannot transfer across identities; browser approval and Stop remain separate. Owner, administrator, analyst and viewer retain existing role boundaries.
3. **Revocation:** Sign-out, membership disablement and provider-side offboarding are tested separately. Record how quickly the application denies future requests, invalidates applicable local sessions and grants, and stops affected browser capture. Re-enabling or restoring from backup does not revive prior grants.
4. **Outage and recovery:** Verify normal sign-in fails closed when the provider is unavailable; the approved emergency path works only within its rules. Verify sign-in resume, rollback, evidence custody and protected audit records under an independent operator.
5. **Sign-off:** Attach a sanitized report to the exact commit and image, including test identities by role only, expected and observed results, observed revocation delay, environment, independent approvers, and unresolved limitations. Hosted test success is not authority to enable production federation.

References: [OpenID Connect Core, authorization code and ID token validation](https://openid.net/specs/openid-connect-core-1_0.html#CodeFlowAuth); [IETF RFC 9700, OAuth security best practices](https://www.rfc-editor.org/rfc/rfc9700.html#section-2); [NIST SP 800-63C-4, federation and assertions](https://pages.nist.gov/800-63-4/sp800-63c.html). These inform the design; they are not proof of compliance.
