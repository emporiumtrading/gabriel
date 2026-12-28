# Local multi-tab investigation

Use only with authorized read-only console accounts. Loading a URL may cause a server-side effect even when the path resembles a list. Test unfamiliar tools in an isolated environment first.

## Start and stop

1. Open **Connect a browser tab** in an open case. Keep the approved HTTPS consoles in the same window and profile. Use **Connect this tab to Gabriel** on each console to give the extension temporary access. Browser permission prompts still apply.
2. Expand **Investigate automatically**. Check one to eight tabs. Provide a non-secret visible account label if Gabriel cannot detect a unique label. Check the tab names and case before approving.
3. Approval permits automatic local storage of visible text, account labels, source URLs and capture metadata without a per-view preview. Use manual Connect instead when you need to redact each view. Do not include credentials or private links.
4. Review the local investigation on the connection page. Open cited evidence to inspect each capture. Check the extension for interrupted schedules. A recent heartbeat alone does not establish successful collection.
5. Use Stop on the connection page to end the group. Verify revocation if the gateway reports a failure. Stopping clears the live summary. Saved case evidence remains subject to normal retention.

## Scope and interpretation

The extension checks the bound document and account. It follows observed same-origin HTTPS list links on a narrow set of paths. Query-bearing links, controls, forms and arbitrary buttons are excluded from automatic navigation. Unknown consoles may yield only an initial view. Embedded frames, offscreen rows, server-side changes and dynamic controls may be missed. A new local Workbench confirmation covers up to 32 views and 32 changed captures per tab during a 15-minute lease. Earlier grants and popup discovery retain the 20-view limit. Scheduled checks normally run every 30 seconds with at most two views per tick. Gaps, unexpected layout or identity changes, expired grants and uncertain receipts can interrupt review earlier.

The live summary holds up to 24 views across the approved tabs. A new capture of the same page replaces its previous version. Each tab keeps its latest view. When space runs out, the room favors distinct check types and outcomes, shared identifiers and populated views. This selection applies only to the live session. Stop clears it and leaves approved evidence in the case. It considers up to 127 typed signals within 64,000 encoded bytes per view, plus a capture-integrity fact. Platform labels and visible assertions are unverified. Explicit field patterns and the generated event schema support local rule checks. Numeric event codes alone supply counts only. Cross-tab links use case-scoped comparisons of explicit identifiers. Shared identifiers can reflect mirrored logs, reused names or unrelated alerts on the same page.

All 13 roles check relevance. A role with no supporting facts abstains. Handoffs apply rule-based challenges to linked evidence and identify missing corroboration. Confidence remains unqualified. No external AI, search submissions, configuration changes or response actions are part of this workflow.

## Local verification

- Run the per-file Docker tests for local investigation, console orientation, browser projection, monitoring, navigation and the scoped Workbench case room. The TLS integration fixture uses a disposable database.
- Run the picker and parallel review Node fixtures, extension package check and picker smoke test under testing/gabriel_browser. The Chromium test uses a temporary extension copy with synthetic host permissions and intercepted HTTP requests. It verifies consent, two-tab navigation, duplicate suppression, live rendering and Stop. The Docker tests exercise the actual gateway separately.
- A real vendor console and its account permissions require separate validation. A successful generated run does not qualify a vendor integration or an AI model.

## Interface mapping and blind hunt pilot

The Workbench extension and the pilot companion use the same page interpretation and permitted link policy. The extension continues to verify the visible account. The operator-run companion in `tooling/scripts/gabriel_hunt_pilot.py` uses an isolated, explicitly selected browser page and its own separate Stop panel. It is not installed by loading the extension. It has no provider adapter.

The companion's default mode maps a plain HTTPS page. It inspects visible headings, links, editors, menu triggers, selectors, disclosures, tabs and buttons, including additional controls exposed by scrolling the page and independent navigation panes. It can open recognized display-only sections on the same origin and inspect the resulting view. It never submits a generic form. Unknown actions stay unverified. Up to five views are visited in a general pass. Custom widgets, nested frames, inaccessible controls and menus beyond the time or interaction limits can remain unexamined. Permission to read one site never authorizes another. Use an account restricted to reading and sites authorized for inspection since a site can attach unexpected behavior to page loads or buttons.

A separate explicit search grant enables a supported training-console adapter. It checks the origin and blank Search screen, maps up to six views, and may submit up to seven searches in ten minutes by default or twelve in adaptive mode. Results are read from visible aggregate tables with a unique marker per query. A maximum of 50,000 input events are considered per search. Only returned groups are analyzed. A stable screen may still be a preview. Investigations can miss low-volume activity, security sources with unfamiliar schemas or data not displayed by the console. Searches can leave history and temporary jobs in the source. Stop prevents subsequent requests and does not cancel an already submitted server job. Do not repeat a denied action. Pass any previously denied stages in the companion's blocked set on subsequent sessions.

The planner runs as `gabriel.identity.hunt_session` in a pinned, network-disabled Docker image. It receives structured result tables. Page text, prior answers, cookies and browser storage are excluded. The browser uses fixed search templates and constrained pivots. Selected account and resource labels can appear in the private report. Treat the report as sensitive. Time adjacency and process names can support investigation, but cannot by themselves establish a causal chain, compromise or data theft.

### Memory and validation

Use a private directory per operator and a separate case identifier. Interface memory stores hashed control and source/destination identifiers, types, observation and interaction counts, visible changes and recency scoped to case and exact origin. Reopening a session requires fresh approval and live observation. Remembered controls never authorize a click or a destination. A blind session ignores prior coverage and writes a separate map. The 512-entry map stores no search results or page text. The report distinguishes controls discovered, attempted interactions and observed changes. A changed view cannot establish that all modules were visited. Clear saved coverage with SurfaceMemory.forget(). Expired entries are ignored after seven days and dropped on the next update. The Workbench performance-test restriction on learned evidence stays in place.

Run the Python contract tests inside the identity test container. Run `python3 -B testing/gabriel_browser/hunt_pilot_smoke.py sha256:<tested-image-id>` with a locally built runtime and Playwright Chromium. The synthetic browser suite intercepts browser requests and uses a real local planner. It tests unrelated site navigation, interface-memory reuse and isolation, read-only search dispatch, wrapped query text, evidence receipts and Stop. Generated pages do not validate third-party command semantics.

### Local specialist execution

The case room and companion distinguish a role's local rule review from its named skill invocation. Each of the 13 roles has an initial binding in `SKILL_INPUTS`. The local selector can also dispatch several case-scoped checks per role using the fact type and closed catalog fields. Each binding filters the role's allowed fact types before calling the local skill library. The report includes the skill, execution status, evidence references and numeric counters. A skipped initial skill names its missing inputs. Additional checks appear only when selected. Each lists its own sources, which may differ from the sources for the role's main finding. A skill that ran can still report an unresolved verification gap. A receipt digest does not prove source custody.

The companion projects up to 12 groups per detailed search into activity facts. The receipt retains the original group intervals. Fact counts describe supplied groups, which may overlap. The search planner uses bounded templates. Roles do not independently control the browser or choose from the entire catalog. No model or remote skill service is invoked.

For offline review, `hunt_session.replay(receipts, blocked)` reconstructs the same planned queries and verifies returned table digests before returning a new report. Use the same planner version and denial list. Preserve the original report separately. Replay is a review of saved observations and cannot add missing telemetry.

### Specialist follow-up decisions

During the detailed review, the incident scoping specialist can run `correlate_system_events` on up to twelve eligible candidate groups per search. It compares the original first-observed timestamps under case-specific device aliases. Multiple projections of one event can match. Counts describe group pairs and do not represent distinct events or independent sources.

If the threat hunter identifies matching network observations with unresolved ownership, and scoping finds nearby activity, the planner can use a remaining search slot for a time-window request. Both groups must match on the selected device, program, peer and port, and their start times must be within five minutes. The follow-up covers fifteen minutes on each side of the selected connection. It groups visible activity by minute and class. It does not retrieve parent processes or command lines. The report preserves the requesting roles, source receipts and answer, including an unanswered request if the session ends early. A nearby account does not establish which account initiated a connection.

The selected search budget and denial list apply to all requests. An earlier denial remains a coverage gap even when the time-window check succeeds. Stop prevents further dispatch. The companion cannot cancel a job already submitted to a console.


### Selecting additional checks

The selector accepts validated local evidence packets. A displayed command, a catalog name in a page heading or an instruction in a log does not select a skill. Role and schema restrictions apply together. The browser supplies only a subset of the fact types supported by the catalog. For example, a successful generated test with a recovery validation packet does not imply that a browser can infer a recovery baseline from login events.

The aggregate pilot can supply observed source spans and uncalibrated timeline points. It takes at most eight groups from each of the relevant tables for these checks. Source timestamps are distinct from receipt time. Missing clock calibration prevents verified ordering. A source address can be a remote peer, and the existence of a record cannot prove uninterrupted monitoring. The separate correlation step counts overlapping groups and does not add to the number of per-role skills shown in the summary.

### Visible table evidence in the extension

Automatic local investigations preserve row and column boundaries in the existing visible-text observation. Manual captures keep the original text format. A complete visible header and matching simple cells are required. HTML tables and ARIA grids can supply alert status, source coverage, authentication and other activity counts, exposure, identity and cloud assertions. Event codes with counts remain descriptive unless the provider semantics are established. An extra column, a hidden cell, a merged cell or a duplicate header can invalidate a row. Unbound fragments cannot independently become prose findings.

For extended tables, each row needs an explicit UTC event time, a complete recognized set of columns and a case-local subject identifier where the schema requires it. A heartbeat example uses Entity ID, Event Time, Metric, Unit, State, Expected, Observed, Tolerance, Window Seconds, Source Kind and Authorized. The metric label selects a local check. Page content cannot name the function, supply detection source code or authorize a response. Unsupported columns, ambiguous subjects and future events can prevent interpretation. The skipped-row indicator only counts rows that reach interpretation. Unrecognized tables and content omitted by collection can be absent from that count.

The collector reuses the top-frame text visibility checks. It reads no input values and grants no further actions. The room reserves space for the capture record and separately accepts up to ten descriptive event counters. Larger reviews keep each view intact and split the views across specialist batches of at most 128 facts. The report flags separate batches because a check can miss a link across batches or count overlapping observations twice. The visible counts describe candidate rows parsed within these bounds. They do not measure total rows or coverage. Case-scoped hashes support correlation across tabs. Raw table identifiers stay out of the summary, while the locally retained evidence still contains approved visible text. Matches are leads. Different sites may reuse labels.

The training-console companion uses a separate result-table parser with per-query markers. These extension changes require the matching Workbench and extension build. They do not update an already installed browser profile.

### Native navigation sections

The Workbench automatic approval prompt includes expansion of native navigation sections. In that local-only workflow the extension can open up to three visible, recognized HTML details disclosures per newly loaded document in a navigation area. It checks the document, account and session again before capture. It skips named accordion groups, forms, custom buttons, downloads and unsupported headings. Discovered links still require the existing same-origin route review and gateway approval. No custom button is clicked. A site may react to a disclosure opening. Use a read-only account. Stop prevents future openings and leaves the current screen in place.

### Specialist execution and view history

Both reports count a specialist once when at least one local skill executed with evidence. The calls total includes additional skills in the current report. A handoff, a rule check or a roster entry alone contributes zero. Expand a role to inspect the skill, status and evidence. A missing input describes an evidence gap. It cannot establish that the activity did not occur.

In investigation cases, “Prioritize unvisited views” is optional and off by default. With consent, this browser profile keeps up to 512 hashed view identifiers and visit times per Workbench endpoint and case. The route hash also incorporates organization and account. This map contains no page text or plain URLs. Hashes can still be linkable to known pages. Entries expire after seven days and are pruned periodically when the extension runs. Performance tests disable this map. Leave it off for blind investigations.

Only newly observed permitted links can be reordered. History cannot authorize navigation. Stop ends the connection and retains the map. After stopping, use “Forget this case’s view history” in the automatic tab picker to clear the map in this profile. This leaves saved case evidence intact.

### Local browser companion and identity follow-up

The companion uses [Playwright for Python](https://github.com/microsoft/playwright-python) with [locator accessibility snapshots](https://playwright.dev/python/docs/api/class-locator#locator-aria-snapshot) (1.49 or later). The approach follows the snapshot and recheck workflow in [Playwright MCP](https://github.com/microsoft/playwright-mcp) and [agent-browser](https://github.com/vercel-labs/agent-browser). It requires neither service. No browser debugging endpoint, external model or remote browsing session is added.

For visible menu triggers, tabs and disclosures with aria-labelledby, the companion checks at most twelve candidate names per scan. It rejects conflicting captions, requires a recognized navigation label, binds the element again before interaction and rescans for delayed controls. The browser map stores no accessibility trees. These checks cannot guarantee that an application attaches only read-only behavior to a control. Use a dedicated read-only account. This is companion behavior. The extension keeps its separate, narrower native disclosure policy.

The identity specialist compares reported endpoints of grouped activity. It checks for a failed logon followed by a remote logon from the same source, a remote logon followed by a share or task event, and explicit credential activity followed by a remote logon on another device. Each candidate requires an exact case-insensitive account label and positive separation of at most fifteen minutes. The separate follow-up compares timestamps within sixty seconds on the same device. A candidate pair is a lead. The comparison does not establish session ownership, authorization, successful lateral movement or verified clock order.

### Choosing a destination for verification

When a search slot remains after endpoint review, identity can ask incident scoping to check the destination of an observed credential event. A qualifying pair requires a matching usable account label, two distinct valid devices, an explicit destination equal to the second device and a remote login starting within fifteen minutes after the first group ends. The planner prefers the shortest qualifying gap. It uses only the observed device and time to select a bounded window. No account label goes into the search. This request takes priority over the network ownership question within the same seven-search budget. If no pair qualifies, the existing network follow-up remains available.

The report separates possible repeat authentication groups from subsequent non-authentication activity under the same label. Other labels, missing labels and events before the login cannot corroborate the lead. The sampled groups do not establish session ownership. A denied operation remains excluded, and an unanswered request stays unanswered. Offline replay can recognize the exact earlier network window when its original query and receipt still verify. Replay sends no new search.

### Comparing explanations and reviewing scope

The companion report derives four local comparisons from verified aggregates when the required inputs are present. Detection engineering checks whether reviewed program names also occur in other process groups. Threat intelligence checks public peer reuse across devices and program names. Alert triage checks device, program, initiation direction and reported timestamps. The malware specialist compares executable or script basenames in resource observations with programs in public network observations. The last two comparisons consider only first and last reported timestamps within ten minutes in the stated order. They never fill the interval between timestamps.

These comparisons have separate names, metrics and receipt references in the role details. They do not satisfy a skipped primary skill, establish a measured false positive rate, verify reputation or authenticate a binary. The device summary cites one-based receipt row numbers. Labels apply only to the cited rows. The summary indexes leads and cannot establish affected systems or accounts. Replays are identified separately from new browser investigations.

### Readiness and recovery evidence across approved tabs

Visible tables can report a host, response check and passed value, or a host, recovery check, result and baseline. These are reported checks only. The room cannot authorize action, infer successful restoration, or combine checks across unrelated targets into a complete response plan. A shared identifier elsewhere on a table does not connect two unrelated specialist rows. The automatic route filter accepts observed list views such as cloud, exposure, posture, backups, dependencies and recovery status within the approved origin.

The connected picker test creates a persistent generated case in a **disposable** local Workbench. Run `python3 -B testing/gabriel_browser/connected_picker_smoke.py --disposable-port PORT --spki-pin PIN` with the test server's TLS public-key pin and enter its one-time Workbench claim ticket at the private prompt. It uses a temporary Chromium profile with fixture-only permissions pre-granted, two generated sites, the packaged extension code and the actual Workbench feed. It checks all thirteen primary skill receipts, the row-linked handoff, feed revocation and deletion of local view history. This test does not validate native permission prompts or real vendor semantics.

### Choosing modules on crowded pages

For automatic case connections the Workbench applies the existing same-origin and read-only section checks **before** limiting the candidate list. It considers one eligible destination per recognized specialist area before duplicate variants. The normal manual discovery list retains its original order. The browser surveys at most 100 visible top-frame links per page. Each orientation can admit up to 20 candidates. A fresh extended grant can queue up to 32 views across those pages, including the initial view. This requires the updated extension, Workbench and schema 67.

After each verified capture, the Workbench prioritizes modules associated with a handoff recipient missing primary skill evidence, then other missing primary skills. It uses only fixed path hints and local skill execution records. This is a routing preference. A module name cannot create a finding or grant navigation. Optional history can move previously visited pages later in the queue. Reranking can reorder pending destinations only. It cannot add unobserved links, move the current cursor or revisit a completed view ahead of schedule.

The live case room shows the number of links seen and eligible destinations for each observation. A priority note describes what evidence was missing at that point. A destination still requires a valid lease, current browser checks and a gateway-approved navigation intent. Neither the link count nor the note establishes that a module was visited.

### Open components and local browser automation

The pilot companion uses [Playwright for Python](https://github.com/microsoft/playwright-python) locally. Its CSS locators can reach controls in open shadow roots. The companion inventories distinct visible component controls among the first 1,000 matching controls. Component widgets never become click targets. Only visible links that pass the existing destination checks can enter the queue. The extension independently inspects up to 64 open roots within a 5,000-element host discovery budget. Both paths check visibility at the link and each containing host, including form and overlay exclusions. Closed roots, frames and unrecognized actions remain gaps. Discovering a link does not establish that the content behind it can be interpreted.

### Reviewing a stopped investigation

Open **Review past browser investigations** in the case or **Browser investigation history** on the connection page. The latest twelve automatic runs with a recorded run ID appear separately. The server uses the case's existing orientation evidence and audit events to group captures. It rechecks the receipt, source binding, integrity, access and retention status before running current local rules. A missing or unverifiable required source prevents a partial result being presented as a successful rebuild. The review accepts at most 256 recorded captures and selects up to 24 views. Specialist checks show evidence links or missing inputs. No browser session is restored.

This is a reconstruction, not an exact transcript. Live headings and navigation choices are not replayed. Older captures without run IDs and manual captures remain separate case evidence. Clearing the extension's optional navigation history does not delete case evidence. Neither browser history nor prior case reviews are inputs to the blind search pilot.

### Checking a sequence across three receipts

The incident scoping role checks whether a reviewed device and program label also occurs in resource activity and a subsequent initiated connection. The three groups must have strictly separated reported intervals within ten minutes in total. Two pairwise matches involving different middle rows cannot satisfy this check. The report cites up to five examples by receipt and row in time order. For unmatched pairs it lists missing resource or connection groups, incompatible timing or unverified initiation. Missing categories may overlap and apply only to the returned sample.

The comparison uses grouped labels. It cannot establish a shared process instance, resource contents, bytes transferred or malicious intent. It makes no additional browser requests.

### Resource coverage across observed devices

The browser pilot keeps one resource search. The planner derives up to eight case-insensitive device and program pairs from safe labels. Signals and connections each return at most 50 groups. Signal sampling favors variety across devices and signal classes. Connection sampling favors public candidates and varies the device and program. Where possible the planner takes one qualifying pair per device before filling additional slots. Pairs with both a file signal and an initiated public connection receive priority, followed by flagged programs. Remaining slots can include other file or initiated public connection groups. Resource rows must match the anchor device, a selected pair or a separately scoped login destination window. Each additional pair uses a digest in the query. This avoids inserting additional raw labels into the query text. It does not anonymize the underlying search results.

Threat Hunting separately checks for a resource group ending strictly before the start of an initiated public connection on the same device and program. Both starts must be within ten minutes. The detailed network projection must reproduce the peer, port, device, program and start time. These projections can overlap. The comparison identifies a lead even if the program was absent from the flagged sample. It cannot establish process identity, file contents, transfer or compromise. Earlier signal-only resource searches remain replayable with their original scope.

Among the same first 50,000 records, the query prioritizes a group per reviewed device, program and category before repeated objects. It still returns at most 50 groups. The planner rejects the table if any row is outside all three scopes. Earlier eight-row signal and connection receipts retain their original templates during replay. The report counts pairs with returned resource groups separately from pairs that support a time-ordered sequence. A full table signals possible truncation. Neither missing groups nor missing matches demonstrate absence.

Offline replay reconstructs the prior device-only template for earlier receipts and enforces its narrower scope. It cannot supply evidence that was never collected.

### Reading the pilot handoffs

Each entry describes a routing decision. A routing decision does not establish that a specialist received a candidate, ran a skill or corroborated a finding. The pilot separates the sending and receiving evidence and names the receiving checks. It labels empty candidate sets, missing inputs, shared receipts, separate samples and follow-up windows explicitly.

Four comparisons can identify common rows. Detection engineering and alert triage compare the reviewed process row. Threat intelligence and triage compare the connection row. The file-name comparison and threat intelligence also use the connection row. Triage and incident scoping require **both** the same process row and the same connection row in one ordered path. The panel shows up to five matching examples. A shared row links checks on a sample and cannot establish independent confirmation.

### Conflicting alert states across tabs

When one approved tab reports an open alert and another reports a resolved alert, the Workbench checks whether the normalized device and alert ID occur together in each typed table row. Only a match on both fields triggers the follow-up. The live room and rebuilt history cite the affected captures and leave current status unknown. The output omits the identifiers and their internal matching keys.

On the affected tabs, available timeline or audit list views take priority over missing specialist inputs. This only reorders eligible destinations already seen on the page. It cannot add a route, revisit a completed destination ahead of schedule, grant access or resolve an alert. A later capture replacing the conflicting view can remove the priority.

### Native Hermes supervision in the local pilot

The engineering goal is to let Hermes supervise read-only investigations across thirteen specialist roles and approved tabs, remember case-specific progress and reconsider unresolved hypotheses. Qualification requires generated local exercises followed by a blind lab run. Neither a successful model call nor a list of thirteen role names establishes that every role used evidence.

The operator companion supports a separate native Hermes supervisor. Compile `tooling/scripts/gabriel_on_device.swift` with `swiftc -parse-as-library` on a Mac with the on-device system model available. Supply the local executable path, the SHA-256 image ID of the built Gabriel Hermes service, a private directory, case ID and ordered list of approved origins to `tooling.scripts.gabriel_local_supervisor.Supervisor`. Use it as a context manager and pass it to `gabriel_hunt_pilot.run` with the explicitly approved primary page, a separate blank Stop panel, and any approved auxiliary page and origin tuples in `extra_tabs`. Search approval is separate. Only the primary supported lab tab can receive searches. Operators must carry forward denied stages. The extension uses a separate opt-in Workbench bridge described below. Provider qualification stays separate.

The isolated native process runs without networking, general-purpose tools, provider keys or a writable installation. It requests inference over a private pipe. The Mac model receives fixed section categories, recent priority labels, the signal category and role gaps. It returns an integer selecting an offered option. The native turn must return that same index. The host checks consent, current page and Stop again before use. A failed decision stops the supervised route. An in-progress inference can finish after Stop and has no authority to dispatch a browser action.

The pilot can prioritize visible approved list views and choose the order of resource and access checks on a shared pivot. Other dependencies, templates, ceilings and validation stay under Gabriel's control. The role progress display comes from partial local evidence reviews. The report separates model routing from local specialist results. Auxiliary tabs are inspected sequentially. Their contents are not automatically mixed with the primary search receipts.

Non-blind sessions can reuse the last 32 priority labels in the same case and origin set for seven days. Six recent labels enter a decision. Blind searches start empty and write a separate journal. Forget removes both files. These labels are decisions, not evidence of successful visits. No browsing authority survives a restart. Raw pages, search results and account values do not belong in this journal.

To exercise the supervised branch on generated sites, run `python3 -B testing/gabriel_browser/hunt_pilot_smoke.py PLANNER_IMAGE_ID HERMES_IMAGE_ID LOCAL_EXECUTABLE` with the two pinned local image IDs and compiled Swift executable. The companion runs the native two-tab exercise when all three arguments are supplied. Without the last two, the existing provider-free deterministic fixture remains available. The generated tabs use intercepted page responses and do not qualify any vendor's live search semantics.

### Local Hermes in the Workbench

Build the Workbench and extension from the same checkout. For a disposable Mac installation, create a private directory with `mktemp -d` outside the repository. Export the absolute path as `GABRIEL_HERMES_QUEUE` in the installation's Compose environment and append `--file compose.gabriel-local-hermes.yml` to the installation's existing file list. Use a different directory for each installation. Start the following operator process from the repository root with the pinned local Hermes image ID and compiled on-device executable.

```sh
python3 -B -m tooling.scripts.gabriel_local_supervisor --queue "$GABRIEL_HERMES_QUEUE" --image "$HERMES_IMAGE_ID" --model "$LOCAL_EXECUTABLE"
```

Wait for the readiness message. Start automatic investigation on the approved tabs. The operator serves decisions until stopped or disconnected. There is no lifetime decision count. With case memory enabled and no prior native review, unanswered questions from the latest imported review can prioritize roles even if their skills ran previously. Only role names with observed, unvisited destinations are included. Prior questions cannot authorize a destination or count as new evidence. Each request contains fixed role names, current and prior coverage gaps, the last lead and an alert conflict flag. The bridge cannot issue a browser operation. A lead and its designated reviewer run first, followed by remaining specialists. Evidence requirements still determine whether a skill runs. Conflicting alert history has priority over model ranking. A timeout, stale decision or missing bridge leaves the rules in charge. Stop invalidates the room even while inference is pending.

The encrypted case history records the decisions with their source captures. For investigation cases, Gabriel verifies the last distinct run in that case and recomputes missing primary skills for planning. Past evidence does not contribute to current findings. Performance tests skip this read. Forgetting browser navigation hints leaves case evidence intact. The blind search companion has a separate journal and receives no case history. The extension does not submit search forms.

For local verification use the disposable two-console fixture with `connected_picker_smoke.run(..., hermes=True)`. Its generated cases must stay separate from live cases. Stop the bridge and the disposable Workbench before removing the private queue.

### Recovering an interrupted pilot

The operator companion accepts an optional `HuntArchive` from `tooling.scripts.gabriel_hunt_archive`. For each new investigation use a fresh 32-character lowercase UUID hex case ID, a separate random 32-byte key and a private operator-owned directory. Keep the key outside the archive in protected local storage. Never send it to a model or save it in the repository. Pass the same case ID and approved origin to the archive and the pilot, with `create=True` on the archive. Do not reuse an existing case directory for a fresh run.

The planner waits for a durable encrypted checkpoint after accepting each table. The browser receives no instruction to continue until that write succeeds. A terminal record binds the number of saved results to the final run status. A missing terminal record means that recovery can establish only a partial review. Recovery never proves that absent results were empty. A crash before a checkpoint may lose the latest result.

To recover, reopen the archive with `create=False`, the original origin, case ID and key. Call `replay(image)` with the same pinned planner image ID. This checks authenticated records, rebuilds the allowed search sequence and verifies table digests in a network-disabled container. Pass the returned report to `offline_report` in `gabriel_hunt_pilot` for a standalone summary. HTML exports contain readable case evidence and require private storage. No browser session, model access, or renewed search authority is restored.

### Competing login sources

Identity Access compares credential groups naming a destination with a remote login on that device under the same usable account label. The review lists other plausible sources and reports timestamp ties separately. It does not infer an ordered sequence from a tie. A named login followed by activity under the same label counts as a lead only if that activity starts strictly after the login group ends and within 15 minutes of its start.

When an ordered login lead exists, a different destination may also have matching credential, login and share observations. The planner offers that alternate destination only if there is one candidate source device for it. The on-device supervisor sees two fixed review descriptions. No account or device labels enter the choice. Either selection consumes the same final window slot. Denying the window excludes both choices. The saved query must match the selected destination and timing exactly during replay. These comparisons cannot establish a common session, access to file contents or a transfer.

### Checking source coverage before interpreting a gap

The first search examines at most 50,000 records. It returns up to 50 device and source groups, ranking groups with recognized evidence fields first. Telemetry Health counts rows with message and recipient fields, web methods and request locations, zone markers, object or share audit fields, and positive outbound byte counters paired with a destination. Only the counts supplement the existing device, source and interval columns. No message, recipient, URL, object name or destination value is returned by this inventory. Different categories may count the same row.

The field check uses all returned groups. The source span check keeps its existing eight-group limit. A full table can omit sources. Unrecognized fields, incomplete collection or data outside the sample can explain a zero count. A zone marker does not identify the delivery mechanism. A byte count alone does not establish which data was sent or whether it was authorized. Older receipts still replay against the exact earlier inventory template and do not gain invented coverage metrics.

### Saved hunt reviews in Workbench

From a case with browser pairing available, open **Saved hunt reviews**. Owners, admins and analysts can inspect the latest twelve imports or approve a new one in an open case. The operator companion exposes `archive.workbench_bundle(image, case_id, purpose)` on a reopened archive. Use the original pinned image, the destination Workbench UUID and its exact purpose (`investigation` or `performance_test`). This version supports archives with only the lineage operation excluded. Keep the returned JSON private. It contains readable evidence, including possible account names and paths. Never paste the archive key or HTML into the form.

The form requires explicit approval to acquire case evidence. It verifies the destination and purpose, reconstructs each allowed query, compares the tables and digests, then saves the bundle through normal encrypted acquisition and custody. The Workbench generates the report again when opened. A successful replay checks internal consistency. It cannot authenticate a submitted source, prove full coverage or authorize new searches. A partial review remains partial.

With case memory enabled and no earlier native browser run, the next approved investigation can prioritize specialists that had no evidence-backed skill results in the latest import. Only role identifiers enter that priority list. A native run takes precedence once available. Performance tests skip this memory. Importing a bundle does not grant a browser lease.

If access observations precede the resource check, a named login group at one timestamp can direct part of the existing search to another device. The report separates missing, different and matching account labels for activity strictly after the group and within fifteen minutes. A shared label does not establish a session. A network observer does not necessarily own the recorded source address.


### Adaptive follow-ups in the local browser pilot

Only after explicit approval for up to twelve searches in this run, pass `adaptive=True, approved_search_limit=12` to the pilot to enable additional comparisons after the initial review. Each new search uses an already observed device and a 15-minute interval on either side of a reported timestamp. Gabriel considers named logins, explicit credential use, initiated connections with public peers, reviewed programs and selected resource categories. It excludes unsafe labels, future timestamps, denied stages and windows centered within 15 minutes of a previous center on the same device. A window denial also disables all adaptive checks.

The local supervisor selects among eligible roles. It sees approved role labels and fixed explanations of the comparisons. It cannot submit arbitrary queries or choose new devices. Local code binds the role to an evidence row and checks the time direction, account or program label and activity class against the returned table. Reports retain row references and distinguish missing labels, different labels and new matches. These comparisons can overlap and do not establish an attack chain.

The pilot stops when no eligible comparison remains, after two consecutive checks without new matches, at twelve searches, on Stop or at the existing time limit. A stopped search may finish on the server. Archive replay reconstructs the allowed comparison and query before accepting each additional table. The Workbench evidence size limit still applies to imports.

### Open-ended review

For an explicitly authorized open-ended search session, pass `adaptive=True, open_review=True, approved_search_limit=None`. This removes the total search count and elapsed-time limits for this run. Existing seven-search and twelve-search modes retain their limits. There is no automatic extension of a browser lease or sign-in.

The open-ended planner considers remaining distinct evidence windows even after two unproductive comparisons. It ends when no eligible lead remains, the analyst presses Stop, a required table cannot be verified, the session changes, or a browser operation fails. Individual search and model timeouts remain in effect. Each search can create a job and search history on the approved console. The operator should keep the Stop control accessible.

For multiple eligible follow-ups, the on-device supervisor receives role names and four numerical summaries per option. These count nearby tables with the same label and device, earlier windows on that device, earlier checks by the role and newly matched groups. No source strings, account names or raw logs enter this comparison prompt. The planner verifies each selected option against its own evidence. A single eligible choice proceeds without a model decision. The archive checks contiguous numbered records and authenticated contents even beyond twelve receipts.

### Challenging recurring traffic

Detection Engineering tests for five consecutive single-second groups on one device under the same program label. It uses four observed gaps with a median of at least ten seconds. Each gap must be within five percent of that median and within two seconds. Groups spanning multiple seconds break the sequence. Scheduled monitoring and routine updates are competing explanations.

Threat Intelligence compares these observations to a unique overlapping endpoint group with exactly the same count and interval and a compatible initiated public connection. For open-ended sessions, once ordinary context checks are exhausted, the planner requests a separate check for each distinct qualifying endpoint group. A second interval under the same program label remains eligible. Overlapping windows pointing to the same endpoint row do not create another job. An accepted empty or partial result closes the attempt while leaving attribution unresolved. It compares the observed count at each of the five seconds to the count initiated toward that peer and port. Missing or inconsistent groups keep attribution unresolved. This does not establish malicious intent or show what was transferred.

Saved reviews can display unanswered questions without submitting a search. Replay does not restore browser permission or contact the console. The search adapter and authorization remain separate from the offline verifier.

### Reusing verified windows

During report generation and replay, Gabriel checks additional specialist questions against previously returned context windows for the same device. A shared time window can support multiple questions without another search. Each comparison requires the relevant account or program label, event category and strict time ordering. Repeated groups across overlapping samples count once per lead. Row pairs can share observations and must not be summed as distinct events. A partial interval or missing match cannot clear a lead.

Detection Engineering also passes recurring network groups to the malware specialist. The specialist checks whether non-routine resource groups under the same device and program labels fall entirely between consecutive observations. The report cites both bounding rows and the intervening row. A path containing `/run/` can occur outside the registry. These comparisons do not prove persistence, common process identity, malicious intent or data transfer.

### Continuing an authorized investigation

A new open-ended companion run can pass a read-only, finalized `HuntArchive` as `resume_from`. Use the same case ID, approved origin and exclusions, with a fresh output archive in a separate private directory. Preserve the earlier archive and its key separately. Select the latest archive for that investigation. Only continue when the analyst has verified that the tab still represents the same environment and data. An origin alone cannot identify a tenant or a restarted lab. For a fresh blind benchmark, omit this option.

The local planner verifies the authenticated receipt chain against the current query templates before proposing any search. It can resume an earlier limited review. It keeps the original query order, timestamps and receipts, and continues numbering from the next question. The output archive contains the inherited prefix and the new receipts. The panel and offline archive review distinguish inherited and new tables. The original archive stays unchanged. No browser permission, provider access or previous search authorization carries over. A partial archive without a final record remains available for offline recovery only.

Continuation exports use the compact `aggregate-review-v3` format and a stable run identifier separate from the earlier review. Reimporting the same export resolves to the same Workbench evidence record. The inherited count is declared by the export. Workbench verifies all table digests and templates, but cannot authenticate the source environment or its continuity from uploaded JSON.

### Optional provider review of a saved hunt

The local planner and the specialist rules continue to work offline. The separate operator helper in `testing/gabriel_specialist_ai/hunt_provider.py` supports an explicitly approved case review using the free-only provider transports and an authenticated owner vault. It is independent of evaluation collection. The helper requires the installed saved-provider adapter. The browser companion does not start cloud inference by itself.

The operator supplies an ordered mapping from specialist role to provider, an active-session cancellation check and a private result writer. The helper replays the saved tables with lineage excluded, derives a list of approved observation descriptions and calls the assigned providers. Plan Groq calls at least 61 seconds apart. Provider reservations are recorded in `.case-usage` and count against the local rolling budget. A capacity failure stops dispatch. Do not automatically repeat a request with an unknown outcome.

The provider sees a role, a fixed question and generic observations identified by temporary numbers. A challenge can include the sending role and one selected observation. The helper excludes raw events, URLs, source labels, case IDs, exact times, local row citations and other models’ prose. The categories still disclose that a behavior may be present. Use only when the analyst has approved disclosure for that case.

Model hypotheses and questions remain separate from the evidence record. The reference check only establishes that the cited observation was offered. It cannot verify the model’s interpretation. No model text becomes a search, browser instruction or incident disposition.

### Outbound counters

In an authorized open-ended review, DFIR can compare a public connection with positive outbound counters when inventory shows overlapping coverage on the same device. The comparison covers the device, destination and source interval. It groups results by counter field and returns counts and coarse peak bands. It does not sum cumulative counters or infer a payload, process, account or theft. A missing counter leaves transfer unresolved.

### First-run device review in the isolated browser pilot

The pilot's optional `specialist_model` argument now also works with a fresh
supervised, archived, open review. The operator must enable the existing
read-only search scope. The pilot waits for a verified observation and a
pending set of specialist comparisons before requesting the first 13 opinions.
It does not wait for a particular search number. A case without an eligible
comparison may complete without that model round.

Before another search, the planner reconstructs the evidence cited by the
specialists and authenticates the selection against the exact receipt prefix.
The local archive records the selection separately. A fresh review exports
as `aggregate-review-v4` with packed tables and priorities, without an
inherited count. Import verifies the binding again. The format records the
evidence relationship only. It cannot prove who authored a selection.

At the end of a successful review each referring specialist can reassess
the results of comparisons linked to its own citations. Each model receives
fixed comparison categories and whether a new match was found. References
and the original observations stay local to the report renderer. A negative
comparison does not exclude activity. New suggestions have no authority to
run searches, grant access, or change the disposition. The encrypted evidence
archive keeps the cited comparisons and excludes generated prose.

Use `GABRIEL_TEST_FRESH_TEAM=1` with the three-argument
`testing/gabriel_browser/hunt_pilot_smoke.py` test for this path. Use
`GABRIEL_TEST_DEVICE_TEAM=1` for the separate continuation exercise.
Both flags are for the synthetic fixture. Neither enables a running
Workbench installation.

### On-device comparison design and replay

The local companion can give a reviewer the categories of events already captured and the kinds of labels they share. The reviewer proposes two different event types, a common program or account label on one device, and a maximum separation of 1–900 seconds. This interval measures the relationship between events. It does not limit the investigation's duration. The reviewer sees the minimum feasible delay for each relationship, without seeing any names, identifiers, timestamps, URLs, search text or raw events. The same label need not match for the question to be offered.

Gabriel verifies the proposed fields and timing, compares only strictly ordered intervals and ignores unknown subjects and events after the capture. Repeated projections of the same label and interval on a device count once. A competing predecessor within 15 minutes keeps a match ambiguous even if the reviewer chose a narrower interval. A single match is a lead. A missing match cannot establish absence of activity. The next model comparison receives up to three preceding results as summaries. The supervisor receives a comparison summary when choosing among eligible follow-ups. The comparison cannot add a search, bypass a blocked operation, change case disposition or authorize a response.

The device team can cite additional program, registry, resource, file and network observations. Gabriel prioritizes unresolved questions with matching source rows when sharing work between specialists. Earlier observation numbers stay intact. The expanded vocabulary is local to the device review.

Finalized archives with comparisons retain the numeric choices bound to their exact evidence checkpoints. Offline replay recomputes every count and example. For these runs, Workbench import uses the packed `aggregate-review-v5` format with specialist priorities and an optional inherited count. Older formats remain supported. Imported plans do not prove model authorship. The verifier rejects supplied counts, unknown fields and invalid receipt bindings. Ordinary capture and access constraints still apply.

Use `GABRIEL_TEST_COMPOSE=1` alongside `GABRIEL_TEST_FRESH_TEAM=1` with the updated on-device executable and a test image containing the comparison verifier. This exercises synthetic pages, encrypted recovery and Workbench validation without writing to an installed case.

### When later evidence changes a finding

Gabriel preserves the original test and recomputes it on the latest tables. The report distinguishes new rows, previously unresolved rows with one or several possible predecessors, and withdrawn links. The supervisor prioritizes changed results. Identity or Threat Hunting receives the relevant question alongside Incident Scoping. The device receives category and count summaries. Row references stay local for verification.

Two comparisons can form a three-event candidate sequence only when the middle row is identical and both tests use the same type of label on the device. A second plausible predecessor disqualifies that link. A sequence shows timing and shared observations. It cannot establish causation, compromise, or the identity of a person. The report shows up to five illustrative sequences and five revisions per test. The counts cover all results.

If the model proposes an unavailable comparison, it can select a complete test from remaining valid combinations at the shortest feasible interval or the full 900 seconds. An invalid second selection ends that attempt. A failed model process does not trigger a substitute choice. Replay validates the chosen comparison at its original checkpoint and recalculates the latest review without another model call.

Run `python3 testing/gabriel_browser/late_evidence_exam.py /path/to/on-device-supervisor` on the test Mac. This small development exercise uses randomly timed and shuffled synthetic tables. It checks all three pairwise tests and separately scores chronology and withdrawals. It does not measure independent discovery of evidence sources.

### Specialist requests during collection

With supervised on-device review enabled, each completed open follow-up can inform the next assignment. Its owner and the specialists who cited the relevant evidence independently consider the result before Gabriel picks the next offered check. The reviewer sees a task description, numerical comparison summaries and whether a previously requested role has yet to perform a subsequent check. Reviewers do not receive raw source rows, prior votes, or browser controls. They can make no request. A timeout or invalid response is recorded separately as unavailable.

Gabriel can choose another option. A single remaining option is identified in the report. Requests cannot add a new operation or change the search destination. Only seven role-specific follow-up templates are available for these requests, although any of the 13 specialists can be a reviewer. Gabriel tracks a requested check by the specialist and the source row offered at that checkpoint. If the same specialist investigates a different observation, the original request stays pending. When that exact option is available again, Gabriel and the reviewers see a reminder. Earlier planners without row mappings support only a role-level reminder.

When the matching table arrives, the original requesters can weigh in before the next assignment alongside the owner and specialists who cited the evidence. Each receives a separate local model session. They receive a reminder and a match count. The row labels and earlier votes stay out of their prompts. The final reassessment also returns results to requesters when no further assignment follows. The pilot groups equivalent results and attaches citations locally.

The report shows the requested source row and the actual subsequent check, including empty returns. A request without a dedicated check may still have related evidence in an overlapping window. Neither completing a check nor finding an empty sample resolves the underlying hypothesis. Reminders do not restore permission to query an excluded source.

The pilot records a handoff only after the successor table has been accepted. A finalized encrypted archive can carry these assignments into a separately approved continuation for the same case, origin, exclusions and pinned planner. Continuation preserves the original specialist citations. Interrupted runs without a final archive record cannot use this path.

Workbench bundles with these requests use `aggregate-review-v6`. For each request round, only the checkpoint and advisory role preferences are imported. The verifier regenerates the available choices, recipients, number of matches and actual successor from the verified tables. It rejects out-of-order checkpoints, unsupported options, incorrect reviewer sets and extra fields. Workbench reconstructs the source rows from accepted tables. It accepts the original owner and citing reviewers for older records, or the complete set including returning requesters. An imported preference cannot add arbitrary reviewers. Valid preferences are still untrusted statements about what reviewers requested. Neither model authorship nor a causal effect on the next assignment can be proved from imported data.

The isolated browser exercise accepts `GABRIEL_TEST_BRANCHING=1` alongside `GABRIEL_TEST_FRESH_TEAM=1` and `GABRIEL_TEST_COMPOSE=1` to introduce extra devices and competing follow-ups. Set `GABRIEL_TEST_RESTART=1` as well to test a separate supervisor starting from a finalized prefix. All browser traffic is intercepted by the synthetic test harness.

### Closing review in the supervised local pilot

Recompile `tooling/scripts/gabriel_on_device.swift` and rebuild the local planner and Workbench from the same source before using this feature. Incident Scoping and DFIR each consider the evidence independently. Gabriel receives their choices and makes a separate recommendation. The model sees fixed evidence descriptions, relative timing, alternatives, candidate checks and measured overlap counts. Identifying labels and absolute event times are resolved locally for the report. Unavailable or invalid responses cannot become a recommendation.

The report distinguishes a sequence of observations from proof of compromise. A positive outbound counter overlapping multiple plausible connections cannot establish which program sent bytes. Matching counters say nothing about contents. The evidence checks remain visible when a reviewer overstates or understates urgency. A reviewer cannot authorize action. The proposed next check can require evidence that the pilot cannot collect.

An `aggregate-review-v7` bundle adds three advisory selections and a binding to the receipt sequence, candidate paths and incomplete coverage flag. Workbench reconstructs the menu, citations and report wording. The binding detects mismatched inputs. It cannot authenticate an individual's vote. Only one example of each path type enters the closing discussion. Other paths remain in the evidence report.

For the generated browser exercise add `GABRIEL_TEST_COUNTER=1` to the branching fresh-team exercise above. The narrower closing exercise can run separately with a pinned planner image and the compiled on-device executable. Substitute `transfer` for `generate` to include competing account evidence.

```sh
set -o pipefail
docker run --rm -i --network none --read-only --cap-drop ALL \
  --entrypoint python "$PLANNER" -B - generate < testing/gabriel_browser/closing_exam.py |
  python3 -B testing/gabriel_browser/closing_exam.py "$REVIEWER"
```

The [classroom](readmes/GABRIEL_DEVICE_TRIALS.md) uses a separate executable built from `gabriel_local_reviewer.swift`. It requires a decision and citation. The browser pilot executable returns a single option for closing review.

### Reviewing saved timelines

When a supervised on-device collection ends, Gabriel can continue comparing the accepted tables before the specialists reassess the case. This step performs no searches. It groups observations by device and one consistent label type, either account or program. Consecutive non-overlapping events of different types up to 900 seconds apart can suggest a comparison. The local model chooses an available pair and a measured or wider interval. It can defer the rest. Invalid responses stop the comparison loop and the live report flags the incomplete review. Stop also discards a response that arrives after cancellation. The archive records completed tests, not the model's reason for stopping.

The measured interval covers all qualifying neighboring pairs for that test. Both windows check for rival predecessors over the full 900 seconds. The comparison also applies to other records of those types, so it can uncover a link between nonconsecutive events. A previously tested combination of categories and label type is reassessed with its original window. It is not automatically widened on later evidence.

Workbench reconstructs these checks from their original checkpoints and tests them again against the latest tables. A competing predecessor withdraws the affected link. Valid sections can remain. A timeline of four or more groups requires the exact same intermediate row and label type at every join. For each of up to five endpoints the report shows one longest route, including intervals in seconds and local citations. Equal-length alternatives are flagged. Length measures coverage of observations and does not increase confidence in cause or attribution. A shared name does not identify a session or process instance.

## Reading a cross-tab lead

When two approved views show different activities on the same host with an identical account or program label, Gabriel can add a question to **Review priorities**. Open both citations and verify the clocks, session and approval record. Shared program names can describe separate processes. A shared account can represent several users. The question alone cannot establish causation or compromise.

The reader accepts a visible table with one host, time including UTC offset, event category and outcome per row. Account and program columns are optional. It recognizes a limited set of column aliases, including Computer, TimeGenerated, user.name and process.name. It rejects unknown extra columns, ambiguous offsets and future observations. Host matching ignores case. Account and program matching preserves case and uses identifiers scoped to the case.

Gabriel compares adjacent event times up to 15 minutes apart across distinct tabs. This interval only affects correlation. Conflicting events at one instant break the sequence. The room recomputes up to 16 questions from the retained observations when evidence changes. A question can prioritize an already available read-only view. It cannot authorize a new destination. The routing model receives the pending role without raw labels or timestamps.

## Following specialist questions

When on-device advice is enabled, the room checks completed questions before ranking the next approved views. Each question has a designated evidence domain. For example, Detection Engineering can request a telemetry check when it suspects parser drift. The supervisor receives the requested role only if a matching, unvisited destination is available. Local ordering also considers the question when the supervisor is unavailable.

The **Follow-up evidence** panel shows the originating question and citations. A prioritized view can remain unvisited. A returned view must match the selected tab and page. The panel names only checks that cited the new capture. A check citing a view does not prove the hypothesis or establish that the entire question was answered. If no check cites the capture, another eligible view can still receive priority. The room withdraws links when their underlying evidence leaves the current selection. Stop clears session questions and the return history. Existing evidence retention and historical review are unchanged.

### Testing a competing explanation

With the local reviewer enabled, a cited return goes back to the sender. **Alternative explanations** shows the sender's next question, the suggested reviewer and links to the original and returned evidence. The reviewer can request evidence about collection, authorization, timing or custody. A question can influence the next eligible view while the investigation is still running. It does not start a new browser session or reopen a stopped connection. The panel counts pending and unavailable reviews separately. There is one challenge round per supported return.

The room preserves a question as evidence accumulates only while its original citations still support the same checks and the model input remains unchanged. Newly added citations belong to their own review. The second-round model sees fixed categories and check names. No raw captured text, entity identifiers, addresses, timestamps or credentials enter these requests. The reviewer does not determine whether an incident occurred.

### Reading an investigation summary

The extension and Workbench history use the same local rules to order reported events from at least two tabs. Each step links to its supporting captures. Identical reports at one instant share a step. A blocked or failed action keeps that outcome. Event order alone cannot demonstrate compromise, causation or data loss.

Events must share a host and a validated trace or logon identifier for an identifier-based timeline. Account and program labels alone yield weaker leads. Those require three event categories for a timeline. Two-category label pairs can still raise follow-up questions. A shared program cannot link different known accounts. The summary flags conflicting identifiers or outcomes, overlapping events and spans over 15 minutes for review. That interval measures continuity of a group, independent of investigation duration. The panel shows up to eight groups and twelve times per group and counts omissions.

A source reporting unauthorized activity takes priority. Otherwise Gabriel asks the analyst to reconcile disputes, investigate sequences or verify coverage as applicable. These are review recommendations. Gabriel does not initiate containment. On an eligible subsequent investigation with memory enabled, unresolved specialist domains from verified case history can influence priorities. New evidence and current permissions are still required. Performance tests skip this transfer of pending priorities.

### Delegation after review

If a second opinion cites a new observation, **Delegation after review** shows the next assignment and its supporting evidence. The Mac reviewer selects a responsibility from all 13 roles. The room checks that the proposed specialist can interpret at least one new signal. A specialist may keep the work. Invalid choices and missing replies count as unavailable. These suggestions can prioritize existing read-only destinations during an active session. They grant no access.

A subsequent return can continue the same process when a check cites a previously unseen category or value in its thread. Repeated signals, unsupported returns and lost citations cannot extend the thread. This also means separate events with the same categorical description can go unexamined. The reviewer receives fixed categories. It cannot inspect raw records or decide whether an incident occurred.

Within the 24-view selection, active second opinions keep their supporting records ahead of redundant views with equal unique evidence value. A replacement still supersedes the old page. Losing a required citation withdraws dependent work. Historical review recomputes local rules without session-only reviewer decisions, so its selection can differ. Stop clears the pending questions and local model queue for the room.

### Downloading a browser investigation report

In a case, open **Review past browser investigations**, select the run and choose **Download investigation report (.txt)**. The download uses the same case permissions, audit bindings and evidence integrity checks as the history page. Unverifiable captures prevent the download. Generating a report records an audit event. It does not contact a model, open a tab, close the case or authorize a response.

The report separates specialist concerns and alternative explanations from the observed event order. Its numbered citations resolve to case evidence IDs and capture times in the final section. Host, account and program numbers are local to this snapshot. They cover supported event rows only. A reported association does not establish that an asset was affected. Treat the file as case material because it contains times, activity and evidence identifiers.

The report is regenerated from the current selection of retained views. It can change when new captures arrive or local rules change. It cannot recover live-only model deliberations or independently establish compromise. Source limits, disputed sequences, skipped rows and unavailable checks are flagged where known.

### When a specialist answers between browser checks

New captures can arrive while the on-device reviewer is still working. Gabriel keeps the pending review and its original deadline if the question, priority, conflict state and original evidence for every check still hold. New supporting records never become retroactive citations. If the question changes or the underlying support disappears, the old reply cannot steer a new assignment.

At the next scheduled navigation check, the gateway can suggest previously observed destinations from that tab. The extension reorders only unvisited slots already in its queue from the current cursor onward. A suggestion cannot add a destination or revive a connection. The gateway checks the question again when the tab requests navigation. A visit counts as a cited return only after a matching capture and a specialist check that cites it. If the relevant views have already been visited, pending questions can remain unanswered.

### How Gabriel checks competing explanations

In **Alternative explanations**, each question shows a separate assessment of retained evidence. A cited page shows that a specialist used the capture. The assessment asks a different question. Does another tab contain a distinct observation about the subject of the returned view?

Gabriel compares approval records by host, change type and incident or alert reference. It compares sensor status by host and source, file custody by artifact type and digest, and event order by host and trace or logon identifier. Conflicting statements can reflect different collection windows, reused identifiers or separate activity. A match across tabs cannot establish independent provenance. Source truth and impact still need verification.

The assessment can use an earlier capture without counting it as a new visit. Mirrored observations, several matching subjects and incomplete comparisons leave the question unresolved. If more than 32 comparisons are present the panel reports omissions and withholds automatic question matching. The room may prioritize another eligible view for an unresolved question. A duplicate signal on a second page does not launch another assignment for the same question. Replacing a source removes its support. The downloadable report reconstructs cross-tab observations from selected case records without restoring session-only model conversations.

### Questions from paired observations

With the opt-in Mac reviewer running, Gabriel can show a draft question when two different tabs report distinct states for the same scoped change, sensor, artifact or session. Open each citation to compare the observations. The two proposed explanations are speculative. A check citing a new view establishes only that the specialist used that view. The question stays open while the pair remains and can prioritize further permitted, unvisited views.

Only fixed descriptions of the two observations enter this local model request. The case retains the evidence links separately. No generated prose becomes a browser command, search, escalation decision, memory lesson or report finding. The returned role must match the domain of the comparison. Invalid, mismatched and expired replies count as unavailable. Replacing a source withdraws its questions and Stop clears pending work. The reviewer needs to be rebuilt with the inquiry mode to support this feature.

### Following a question across views

Gabriel keeps the first distinct pair of unambiguous cross-tab observations as the basis for a question. It compares a returned view against the original subject. The panel identifies repeated records, unrelated subjects, ambiguous matches, observations without a specialist citation, timeline conflicts and additional observations. Additional evidence can trigger another review. It does not establish which explanation is correct.

The supervisor receives only a fixed role and outcome for each distinct return status. Its most recent choice can reorder supported, unvisited routes within the approved tab. A shared review of the same returned view and identical categorical inputs can support several paths. Each path keeps its own evidence links. Replacing the original evidence withdraws dependent work. Stop clears live questions and pending requests.

The run report rebuilds source comparisons for approval, delivery and artifact records from retained views, with separate citation lists for each state. It does not preserve draft model prose. The chronology section withholds ordering for disputed sessions.

### Checking linked-view coverage

The case room, history and downloaded report show how many distinct supported links were identified and how many lack a recorded capture. The same destination on two approved tabs counts twice. Repeat visits on one tab count once. Coverage survives eviction from the working set and is rebuilt from verified orientation records on replay. Counts exclude links the current rules cannot interpret, links beyond the orientation candidate limit and hidden controls. Zero remaining links does not establish full platform coverage.

A page with no onward links may still have eligible siblings discovered earlier on that tab. The supervisor can rank those siblings. The extension can only reorder its own unvisited queue. When no role-specific destination remains, Gabriel offers reviewers with a check citing the current observation. It skips delegation for an empty view. Local scheduling continues even if there is no model choice.

When same-case memory is enabled for an investigation, an uncaptured area can supply a pending role on the next run. It must match a newly offered destination. Missing primary skills and uncaptured links are counted separately. No prior URL becomes a navigation grant. Performance tests and blind runs do not import these route hints.
