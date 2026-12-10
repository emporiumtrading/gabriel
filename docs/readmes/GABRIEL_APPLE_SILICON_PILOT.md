# Apple Silicon pilot and restricted provider probe

Owner-supplied host: macOS, Apple Silicon, Docker Desktop installed, 18 GB unified memory. Use a lean core pilot: provisional Docker allocation 6 GB RAM and 4 CPUs, leaving memory for macOS and the browser. Use cloud inference, not a local model. Optional Wazuh/IR tools are separate profiles or separate lab hosts; do not start all ten on this machine. These are initial resource targets, not measured sizing guarantees. Watch memory pressure, swap, disk and latency during pilot UAT and tune from evidence.

Build/run Linux ARM64 containers natively. The ARM64 CI job first builds/import-checks the core image on a Linux ARM64 runner, then runs the matching-image PostgreSQL/restart/restore and runtime/foundation gates. Record exact-source results before accepting those later checks. Linux ARM64 tests do not accept macOS Docker Desktop pairing, certificate trust, volume permissions, startup or consumer Chrome/Brave. Actual Mac UAT and complete Docker onboarding remain release gates. No appliance or separate manually managed Ubuntu VM is required for the intended Desktop path.

## Current native operator preflight (not run)

The exact hosted-verified candidate is [draft #189](https://github.com/emporiumtrading/gabriel/pull/189), commit `856e7e6bf212cf98aa60086b1b6e547113fd792b`. Its 16 hosted workflows passed, including [packaged Chrome and Brave](https://github.com/emporiumtrading/gabriel/actions/runs/48568076627). This verifies hosted Linux and generated fixtures only. Native Apple Silicon, VoiceOver, operator acceptance, and model/console qualification remain open.

Start Docker Desktop. Run the following from a directory where a new checkout can be created. Port 9444 must be free; if another service already uses it, choose a different unused port. Keep the install outside Git and away from other Gabriel data. The one-time setup and browser checks require no AI key.

```bash
git clone --branch feat/gabriel-integrated-review-reporting --single-branch https://github.com/emporiumtrading/gabriel.git gabriel-mac-review-189
cd gabriel-mac-review-189
git switch --detach 856e7e6bf212cf98aa60086b1b6e547113fd792b
test "$(git rev-parse HEAD)" = 856e7e6bf212cf98aa60086b1b6e547113fd792b
uname -m
docker version
docker compose version
mac_review="$(mktemp -d "$HOME/gabriel-mac-review-189.XXXXXX")"
install="$mac_review/private-install"
python3 tooling/scripts/gabriel_install.py prepare "$install" --port 9444
python3 tooling/scripts/gabriel_install.py initialize "$install" --organization 'Generated Mac review' --username owner
python3 tooling/scripts/gabriel_install.py open "$install"
```

Use the [private installer](GABRIEL_TEST_INSTALLATION.md) and [browser client setup](README.GABRIEL_BROWSER_CLIENT.md) for certificate trust and unpacked extension setup from this checkout. Do not bypass trust errors. Run Chrome and Brave separately, using a fresh case for each browser and only generated pages. Record the OS and browser versions, exact source and local image ID/architecture, runtime resources and UTC test time.

- Choose one of two generated tabs. Verify that scope is displayed and the other tab is untouched. Preview without sharing, decline once, then approve one capture. Confirm exactly one case receipt.
- Stop in the case. Verify the old scope cannot capture again, the receipt survives, and a new pairing asks for fresh approval.
- With actual VoiceOver, repeat the scope, unchecked consent, receipt and Stop steps with the keyboard. If an announcement or focus step fails, record what was read and where focus went. Do not substitute a hosted accessibility-tree or automated keyboard result.
- Record sleep/resume and restart independently; do not infer server revocation from either. Follow the isolated backup/restore runbook for generated data before documenting native recovery. Stop only this private test installation when finished.

Use the [operator acceptance evidence sheet](GABRIEL_COMPLETION_REGISTER.md#operator-acceptance-evidence-sheet-unfilled). Keep receipts, screenshots and notes free of tokens, private data, or generated installation secrets. Leave any unattempted gate marked **Not run**. This is not production admission.

## Historical restricted OpenRouter probe (October 2026)
The owner confirmed saving `OPENROUTER_API_KEY` as a GitHub Actions secret. Do not retrieve it into chat, code, build arguments, generic test logs or artifacts. Only the isolated live probe step receives it at runtime; software/ARM64 tests do not receive it. The probe image contains stdlib code and generated development data, no offensive runtime, database DSN, vault key, browser profile or production evidence. Production will use the encrypted backend vault and a restricted dispatcher, not this CI environment variable.

Workflow `gabriel-provider-probe.yml` serializes live probes for the dedicated key. Only a same-repository PR on `feature/gabriel-provider-probe` can reach the live job, after software tests pass. Fork PRs and ordinary feature branches cannot. Each invocation makes at most two calls, no retries/fallbacks/redirects, to the two Gemini candidates on Google Vertex through OpenRouter. Fixed-host TLS, data-collection denial, required ZDR, parameter support, price ceilings and bounded request/output sizes apply. If no compliant route exists, it fails rather than relaxes policy. No regional-residency promise is made for this synthetic-only global endpoint.

Before each call, the key metadata must show an inference-only key, monthly reset, a nonzero cap at most $18 and at least $0.02 remaining. Daily credit plus BYOK usage with the run allowance must stay below $0.50, and monthly usage plus allowance below $18. Missing/invalid billing metadata denies calls. Provider caps are at most $0.50/M input and $3/M output with no per-request fee; at most 8,000 input and 768 output tokens are admitted in returned usage, and measured cost must be at most $0.01 per call. Wire input is capped at 7,000 bytes; it is a conservative input-size bound, not a certified tokenizer bound. The account/key ceiling remains important. Other applications concurrently using the same key are outside the probe's serialization; use a dedicated key. No automatic top-up is performed.

The probe submits only the fixed authored development question and observations. Case/family/class IDs, acceptable labels and rationales are excluded from the request. It checks response model/provider, finish state, source references, actual usage/cost and the known development escalation expectation. Successful responses are genuine provider outputs, never canned answers. Software tests use explicit fake HTTP responses solely to verify protocol handling. A timeout/invalid response preserves incomplete status and possible unknown cost; no blind retry occurs. Retained outputs are generated-only, exclude credentials and always state `quality_qualified: false` and `production_admission: false`.

This is connection/contract evidence on one known example, not the 60-family expert-held-out evaluation, poisoning/privacy effectiveness proof, full coordinator or production worker. Actual model quality, qualified analyst adjudication, secure production transport, confidentiality policy admission and Mac pilot/release acceptance remain open. GitHub secret existence or successful model connectivity does not close those requirements.

References checked 20 October 2026: https://openrouter.ai/docs/guides/routing/provider-selection and https://openrouter.ai/docs/api/api-reference/api-keys/get-current-api-key .

### First verification outcome

Source `448a9d43cb52542bc6d827ccc237b08a86c781b7` passed thirteen container-isolated probe software tests and a real native Linux ARM64 core-image build/import check in workflow `39458006340`. ARM64 image: `sha256:4c2edf421bc2b988d3c2702003c8a842356949790df6a5242636d91edb44e772`. The live job reached authenticated key metadata and returned `key_requires_monthly_limit_at_most_18_usd`, with zero attempted/completed paid calls and no unknown cost. This means the cap and/or reset setting needs correction; it does not identify which setting is absent, and it does not qualify either Gemini model. Full regression/source artifacts remain subject to the ledger's recorded results. Once the existing key has a cap at most $18 and monthly reset, the failed live job can be rerun without replacing the secret if its value is unchanged.
