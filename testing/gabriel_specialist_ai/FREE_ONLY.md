# Gabriel R1 Free AI Only

This launcher evaluates GPT-OSS-120B for all 13 specialists on the E2 holdout. Each provider gets a separate run of 20 minimized requests per specialist. The production Workbench and other launchers retain their own routing and billing rules.

## Start a session

1. Start Docker Desktop and open the installed Gabriel-Free-AI.command in a private Terminal. The repository's free_launcher.command is the template and requires a packaged cohort.
2. Choose 1 for [Groq](https://console.groq.com/keys) or 2 for [Cloudflare Workers AI](https://developers.cloudflare.com/workers-ai/get-started/rest-api/).
3. Verify the selected organization or account is dedicated to this evaluation and on the Free plan with paid usage disabled. If unsure, press Control-C. Gabriel cannot verify the billing tier or detect other workloads using the same account. Paid credentials can incur charges.
4. Type `GROQ FREE` or `CLOUDFLARE FREE`. Cloudflare also requires the 32-character lowercase hexadecimal account ID. Enter the matching API key or scoped Workers AI token at the hidden prompt. Return starts inference immediately. Never put secrets in a command, file or chat.

## Resume and review

The launcher connects only to the selected provider and has no paid fallback. It reserves capacity before dispatch and stops on quota errors, unexpected replies or reported charges. It uses rolling 24-hour limits of 100 requests and 200,000 tokens for Groq, or an estimated 10,000 neurons for Cloudflare. Check [Groq limits](https://console.groq.com/docs/rate-limits) and [Workers AI pricing](https://developers.cloudflare.com/workers-ai/platform/pricing/) before running. The provider may impose lower limits.

Reopen the same package after a quota reset and select the same provider. Saved responses are reused. Control-C during an active call can leave an unresolved reservation. Reconcile it against provider records before any retry. Keep the results private and preserve the reservation files.

From the installed directory, run `./Gabriel-Free-AI.command --check groq` or substitute `cloudflare` to verify package integrity, authorization and network isolation without inference. Each provider directory binds its own manifest to the source seal and sharing approval. Keep the original seal unchanged.

After collection, complete each specialist's worksheet as reviews.json and reconcile billing.json in the provider directory using generation IDs and verified zero costs. Missing billing fields in a response do not prove zero cost. Run `./Gabriel-Free-AI.command --score groq` or substitute `cloudflare` for offline scoring. Neither simulation nor scoring grants production admission.

## Workbench integration

For the single-owner R1 demo, build Dockerfile.free from the repository root with BASE set to the existing local installation image. Tag it gabriel-free-workbench:local. Set GABRIEL_FREE_PATH to the absolute directory of the verified package and append compose.gabriel-free-e2.yml after the installation, database TLS and specialist AI overlays when opening a fresh Workbench session. Both dedicated proxies use the internal AI network. Keep the package private. The two result folders must be writable by the container user. Omit this optional overlay on a subsequent fresh launch to return to the base image.

In **My AI key → Manage free providers and usage**, enable Free AI Only and test a dedicated Free account. The check reads the model catalog without sending exercises. The connection lasts up to four hours in server memory. The browser or session may expire earlier. Disconnect clears the local connection. Revoke compromised tokens at the provider.

Choose the approved model route and confirm sharing before starting. Each provider runs the full cohort independently. Refresh progress to see local estimates. Pause stops future dispatch after any in-flight request. Signing out or turning off the mode clears both credentials. The UI and Terminal use the same receipts, limits and file locks. Use a single runner per provider. The mode applies only to E2 and does not change funding or admission rules for case analysis.

### Live evaluation

The Free AI Only page updates its comparison every 15 seconds without replacing forms. Each row counts saved decisions, matches against approved labels, abstentions and critical cases without escalation. Matches and abstentions may overlap. A critical miss blocks qualification. Neither the table nor the local quota estimate establishes provider billing. If a seal, reservation or receipt fails verification the table withholds that provider's figures.

Groq and Cloudflare may evaluate the same sealed cohort concurrently. Each provider has an independent model check, approval, run lock, quota, receipt directory and pause control. While one provider runs, connect, start, pause or disconnect the other independently. Pause the running provider before changing its key. Refresh the controls after a batch stops. No provider starts automatically.

### Parallel view for a running older installation

For a single-owner installation that cannot restart mid-run, build Dockerfile.free with the same installation base and tag the image gabriel-evaluation-live:local. Append compose.gabriel-free-live.yml after the E2 overlay. Use the existing Compose project, its trusted package and TLS environment. Start only the extra services with `up -d --no-deps evaluation-live evaluation-entry`. The local HTTPS listener defaults to port 53660 and serves only /personal-providers/free. It requires an authenticated owner in the same localhost browser profile. Open the address directly in that profile.

This second Workbench process shares the sealed receipts and file locks. It cannot import or revoke the original process's in-memory credentials. Keep the original window for its connections and pause control. Use the parallel page to monitor both providers or connect a new one. A provider already connected in another process may require key entry again here. When Groq is running in the original window, start only Cloudflare in the updated view, or vice versa. After all runs are idle, the next regular launch with the updated Workbench image and E2 overlay includes the same dashboard and controls without the extra listener.
