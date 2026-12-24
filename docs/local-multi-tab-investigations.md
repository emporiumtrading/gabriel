# Local multi-tab investigation

Use only with authorized read-only console accounts. Loading a URL may cause a server-side effect even when the path resembles a list. Test unfamiliar tools in an isolated environment first.

## Start and stop

1. Open **Connect a browser tab** in an open case. Keep the approved HTTPS consoles in the same window and profile. Use **Connect this tab to Gabriel** on each console to give the extension temporary access. Browser permission prompts still apply.
2. Expand **Investigate automatically**. Check one to eight tabs. Provide a non-secret visible account label if Gabriel cannot detect a unique label. Check the tab names and case before approving.
3. Approval permits automatic local storage of visible text, account labels, source URLs and capture metadata without a per-view preview. Use manual Connect instead when you need to redact each view. Do not include credentials or private links.
4. Review the local investigation on the connection page. Open cited evidence to inspect each capture. Check the extension for interrupted schedules. A recent heartbeat alone does not establish successful collection.
5. Use Stop on the connection page to end the group. Verify revocation if the gateway reports a failure. Stopping clears the live summary. Saved case evidence remains subject to normal retention.

## Scope and interpretation

The extension checks the bound document and account. It follows observed same-origin HTTPS list links on a narrow set of paths. Query-bearing links, controls, forms and arbitrary buttons are excluded from automatic navigation. Unknown consoles may yield only an initial view. Embedded frames, offscreen rows, server-side changes and dynamic controls may be missed. Each tab has a 15-minute lease, 20 views and 32 changed captures at most. Scheduled checks normally run every 30 seconds with at most two views per tick. Gaps, unexpected layout or identity changes, expired grants and uncertain receipts can interrupt review earlier.

The live summary keeps up to three recent changed views per tab. It considers up to four typed signals plus a capture-integrity fact per view. Platform labels and visible assertions are unverified. Explicit field patterns and the generated event schema support local rule checks. Numeric event codes alone supply counts only. Cross-tab links use case-scoped comparisons of explicit identifiers. Shared identifiers can reflect mirrored logs, reused names or unrelated alerts on the same page.

All 13 roles check relevance. A role with no supporting facts abstains. Handoffs apply rule-based challenges to linked evidence and identify missing corroboration. Confidence remains unqualified. No external AI, search submissions, configuration changes or response actions are part of this workflow.

## Local verification

- Run the per-file Docker tests for local investigation, console orientation, browser projection, monitoring, navigation and the scoped Workbench case room. The TLS integration fixture uses a disposable database.
- Run the picker and parallel review Node fixtures, extension package check and picker smoke test under testing/gabriel_browser. The Chromium test uses a temporary extension copy with synthetic host permissions and intercepted HTTP requests. It verifies consent, two-tab navigation, duplicate suppression, live rendering and Stop. The Docker tests exercise the actual gateway separately.
- A real vendor console and its account permissions require separate validation. A successful generated run does not qualify a vendor integration or an AI model.
