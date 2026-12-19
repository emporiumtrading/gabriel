# Browser client and native-TLS gateway

Status: server/package component and actual Chrome for Testing/Brave generated-console journeys verified; independent and pilot acceptance pending. Original server source `35d2d38da6241ad2e17a1c0a48c3aedb8936a4ca` passed 579 tests plus actual restart/restore; the subsequent 589-case gate adds compact-ID and report regression. Browser source `1fecd75d8c0d99ba8f956b23943fd0c6d2a4ce71` passed 19 journey checks per browser in hosted PR run `39218948832` and its push run, including consent/pause denials, receipt inspection and persistent paired scope. See the ledger for exact source/package/image/artifact evidence and repair history. This adds a real Manifest V3 extension and a finite HTTPS gateway to the existing observation service. It does not establish accepted B0 review, actual console compatibility, autonomous hunting or release readiness. The [requirement reconciliation](GABRIEL_REQUIREMENT_STATUS.md) tracks all forty PRD requirements.

## Connect one tab from a case

1. Sign in to the local workbench as an owner, administrator or analyst. Open a case and select **Connect a browser tab**. The download is the Gabriel extension packaged with this installation. The workbench checks its version and SHA-256 before serving it.
2. If local extensions are allowed, unzip the package in a folder you can keep. Use a dedicated profile. Go to **chrome://extensions** or **brave://extensions**, enable **Developer mode** and use **Load unpacked** on the folder with the manifest. If the download is unavailable or your organization manages extensions, ask your operator for the reviewed package.
3. Copy the 32-letter extension ID into the case and choose **Generate a connection code**. Keep it private. You see it once and need it for both steps of this pairing.
4. Sign into the console yourself. In the Gabriel popup, choose the browser, enter a non-secret account label and click **Select current page**. Enter your exact local workbench HTTPS address, allow that address, paste the code and choose **Send selected tab to workbench** within three minutes.
5. Back in the case, check the account, site, scope and time limit. Approve read-only sharing if correct. In the same tab’s popup paste the same code and click **Pair** within one minute. If you lose the code, stop the connection and start again.
6. Click **Preview selected text**, remove sensitive details, approve the individual share and choose **Share reviewed text**. Check the receipt and the case evidence. If confirmation is missing, inspect the receipts before retrying. **Stop or cancel this connection** in the case revokes the server lease.

The case connection allows up to eight manual captures over five minutes. AI sharing, scheduled collection and navigation are off. A heartbeat only shows that the extension has contacted the workbench recently. A preview is valid for one share on the selected document and connection. After switching tabs, pausing, or restarting the extension, preview again and approve only the text you intend to share.

## Updating and recovering a connection

The matching extension is **0.4.1**. Its permissions are unchanged. Stop each old pairing from Gabriel and the browser, check outstanding receipts, verify the new package checksum against the case download and reload the reviewed extension folder. Confirm its ID again. Prior lease receipts stay in the database. An earlier package cannot display the new recovery warnings.

- **Lost capture reply.** Select **Check capture receipts**. Gabriel compares the lease, sequence and request ID. A missing, pending or different receipt leaves the attempt unresolved. Do not repeat it. Open the case and ask the operator to reconcile it.
- **Closed tab, interrupted schedule or changed layout.** Inspect **Browser health**, stop the previous lease, check the account and read-only scope, and pair the intended page again. Only approved discovery checks visible headings, page title and link changes. Page labels are hints. Confirm the intended view manually.
- **Browser restart.** The popup can report an earlier unconfirmed pairing or receipt. The warning uses random local markers and attempt times. It has no server token, case ID, address, account, page contents or preview. Warnings are limited to the latest 64 unresolved attempts within a day and pruned at status checks. An expired warning gives no evidence of revocation. Check the actual lease in Gabriel.

## Standalone operator workflow

Use the identity/case image with its existing private application DSN, evidence keyring and encrypted evidence volume. The operator authenticates to Gabriel through its existing CLI. External-console sign-in remains entirely human. The initial gateway supports one approved lease per process, one worker, and at most its original five-minute expiry. Loss/restart of the process requires a fresh private bootstrap and pairing; a durable start marker prevents reuse.

1. Load the reviewed extension directory in a dedicated Chrome/Brave lab profile using the browser's unpacked-extension developer workflow. This is a development package, not a published store distribution.
2. Open an already authenticated approved HTTPS console page. Open Gabriel from its browser action, choose Chrome or Brave and enter a non-secret account label. Select the current page. Copy the displayed context to an operator-owned private JSON file; it contains browser-produced tab/document identity and no credentials.
3. Create a case/browser task with the existing operator CLI. Prepare a new absolute private bootstrap directory using the exact endpoint and extension origin displayed by the client:

```bash
python -m gabriel.identity.gateway_cli prepare --token-file /operator/human-session --task-id TASK_UUID --case-id CASE_UUID --context-file /operator/context.json --endpoint https://GABRIEL_HOST:8443 --extension-origin chrome-extension://EXTENSION_ID --directory /operator/new-pair --approve-observation-sharing
python -m gabriel.identity.gateway_cli serve --configuration /operator/new-pair/gateway.json --certificate /operator/server.pem --key /operator/server.key --bind 127.0.0.1:8443
```

The endpoint must be an exact HTTPS origin with a certificate trusted by the engineer's browser. The default listener is loopback; remote exposure, certificate ownership and deployment require explicit operational configuration/review. Native TLS is required; unreviewed reverse-proxy forwarding is refused. The app has no HTTP login or lease-issuance endpoint, arbitrary request proxy, shell or tool dispatcher. One process/worker owns one in-memory claim state; do not launch multiple workers with the same bootstrap.

Preparation writes private mode-0600 human-session, peer, ticket and configuration documents inside a newly created mode-0700 directory. Existing files/directories are never overwritten. A preparation publication failure attempts to revoke the issued lease; incomplete bootstraps stay unusable and need operator inspection. Keep these files under the operational credential-retention policy. The general human token stays on the trusted gateway side and never enters the extension or a page.

4. In the extension, enter the exact endpoint, explicitly grant access only to that Gabriel origin, and enter the ticket from the private `claim.json`. Claiming is single-use and lasts at most sixty seconds from gateway worker start, never beyond the underlying lease. The configuration stores only the ticket digest; the plaintext ticket file is the operator handoff artifact. No ticket/token is placed in a URL.
5. Preview the selected page text, remove sensitive text, check the sharing approval and send. The text is stored through real encrypted evidence/custody. Read the receipt; uncertain outcomes require receipt lookup or operator reconciliation, never blind recapture. A pairing-only lease cannot share.
6. Pause disables local sharing; resume checks current scope/heartbeat and requires a new preview. Stop immediately clears local authority and aborts local requests, then attempts server disconnect. The UI distinguishes confirmed and unconfirmed disconnect. Server-side revocation and expiry remain authoritative for already admitted work.

## Boundaries and lifecycle

The extension uses `activeTab`, `scripting` and restricted `storage`; the optional HTTPS host pattern enables a user gesture to grant only the selected Gabriel origin. It installs no broad host grant, content-script listener, externally connectable command channel, cookie/history/debugger/native-messaging/clipboard authority or remote executable code. Page scripts never receive a credential. Sender validation accepts only the extension-owned popup page.

Collection initially covers fully rendered text nodes within the top-frame viewport, excluding form/editable/hidden/script content and clipped elements. It refuses excessive text/complexity rather than silently truncating. Frames, virtualized rows, overlays, images and canvas remain unverified; previews are always partial. Preview bodies live only in the popup's memory and are cleared on hiding/sharing/pause/stop. No ordinary storage contains collected text. A non-sensitive pending request cursor survives worker suspension so the next attempt must inspect receipts rather than duplicate a possibly admitted capture.

Current tab/document/URL checks precede operations. Tab close/navigation or permission removal stops the local pairing. Page/account/endpoint changes need new approval; the account label remains an engineer declaration, not independent authentication. Popup heartbeats run while the visible paired popup is active. Browser suspension/background scheduling does not establish continuous coverage; a gap beyond forty-five seconds requires fresh pairing. Original logout, downgrade, cancellation and expiry are enforced by the backend.

Gateway responses are no-store JSON with exact extension-origin CORS. Origin is defense in depth, not authentication. Request/body/schema/method/path/host/forwarding restrictions, short-lived cryptographic credentials, original-session binding, serialized operations, one-use claims and per-process request limits all apply. The gateway fetches no console URLs. Observation failures report `not_confirmed`, because an encrypted artifact may already have been admitted before receipt failure. The engineer's existing `observation-list` and `observation-reconcile` CLI remain the recovery authority after peer loss.

## Acceptance

Native-TLS/real PostgreSQL tests exercise valid claims, replay/concurrency, wrong origin/host/context/ticket, duplicate JSON, invalid TLS trust, audit failure, original-session loss, cancellation, bootstrap restart and actual encrypted observation receipts. Packaged-browser execution and real console/human UAT must be recorded separately; passing server tests is not a browser pass. Exact dependency/browser/package/source evidence belongs in the ledger. Full product UAT, independent security/privacy/protocol review, managed distribution and post-release acceptance remain open.
