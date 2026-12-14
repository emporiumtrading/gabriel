# Gabriel engineering completion goal

**Proposed for execution** · 14 December 2026 · Gabriel — The Defender

Complete and verify every locally implementable part of Gabriel’s 38-item register. An analyst should be able to open a case, connect approved sources, investigate the evidence, review findings and hand off a decision without requiring a production AI account.

## What success looks like

Close the engineering goal only when all 38 entries have evidence for their local scope, every applicable check passes on the published revision and the remaining external decisions are named. An unfinished code path stays open even if the build passes.

**First delivery** — Start with five confirmed gaps. Fix live activity delay (18), access to older cases (21), the case summary (22), certificate renewal (26) and source freshness (28). Then complete the connected investigation workflow and supporting controls.

**Working method** — Use generated records, isolated services and controlled failures for engineering work. Keep real account access, independent qualification, deployment approval and native Mac user testing on a separate acceptance list. Continue unaffected work whenever one dependency is unavailable.

**Options** — Items 2 and 3 are pilot options. Items 7, 8, 14 and 35 are later options. Test their local behavior without committing to a provider, distribution method or managed service.

**Authority and safety** — Keep human sign-in, role checks, separate consent for page capture and AI sharing, evidence integrity and spending limits intact. Live model use, external notifications, production adapters, deployment and external response remain disabled unless separately authorized.

## Starting point

Draft PR #192 at 1c03763f passed 16 workflows. The audit mapped 68 overlapping requirement references to 55 local implementations or safeguards, nine limited areas and four deferred response references. Those counts describe the starting point. They do not close the 38 work items.

[GitHub PR #192](https://github.com/emporiumtrading/gabriel/pull/192) · [Baseline commit](https://github.com/emporiumtrading/gabriel/commit/1c03763f50260a84550e78f04b840ef9906fe0ea) · [Reviewed build records](https://github.com/emporiumtrading/gabriel/tree/4773817c95fa3774542fd3b6b318dd8699f9c50b/docs/builds/1c03763f)

The original 17 items and additional items 18–38 keep their register numbers. The order below follows the investigation workflow. Use the numbered links to inspect each source at the reviewed revision. Check an item only when its local result is verified. Record external acceptance separately.

## The analyst workbench

An analyst can open the right case, understand what has happened and move between views without losing the selected evidence or run.

- [ ] **[#18 · Live activity](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/workbench.py#L157)** — Replace the 10-second refresh. Show changes to active, new and removed runs within five seconds while updates are on.
  - **Local check** — Measure the delay from a saved change to its display. Pause, resume and simulate a failed refresh. Preserve focus, privacy and idle timeout. Flag stale results.
  - **Baseline** — Confirmed gap · Pilot · WB-006 and Workbench §14
  - **Separate evidence or decision** — Measure the target on supported hardware. Keep the independent 30-second reminder checks separate.

- [ ] **[#19 · Case navigation](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/workbench.py#L1331)** — Provide a consistent route to Overview, Chat, Live activity, Sources, Evidence, Correlations, Approvals and History.
  - **Local check** — Open an older run and follow its report back to the same evidence. Check all eight destinations and deny access to a different case.
  - **Baseline** — Partial · Pilot · Workbench §10
  - **Separate evidence or decision** — Analyst navigation and access checks across all eight destinations.

- [ ] **[#20 · First use](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_WORKBENCH_PRD.md#L95)** — Show the current setup, blocked reasons and next action together. Link specialists, reports, browser health, AI readiness, recovery and settings.
  - **Local check** — Use a clean installation with no AI key. Reach tab preflight from a case without a terminal or file exchange. Distinguish missing setup from a policy block.
  - **Baseline** — Partial · Pilot · Workbench §§7.1, 10
  - **Separate evidence or decision** — Observe an unfamiliar analyst reach preflight without file handling.

- [ ] **[#21 · Older cases](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/cases.py#L267)** — Add search, filters and paging to Cases and other queues that omit older records. Show case owner, priority and status.
  - **Local check** — Create over 100 cases. Find a permitted older case, confirm stable page boundaries and keep hidden records out of result counts.
  - **Baseline** — Confirmed gap · Pilot · WB-012, 015 and Workbench §10
  - **Separate evidence or decision** — Local tests above 100 cases and checks that permissions still apply.

- [ ] **[#22 · Case summary](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/workbench.py#L3253)** — Replace fixed coverage and assessment text with current evidence, human decisions, freshness, missing sources and open questions.
  - **Local check** — Compare empty, assessed, corrected and stale cases. An unreviewed answer must never appear as a confirmed incident.
  - **Baseline** — Confirmed gap · Pilot · GAB-025–026, WB-012
  - **Separate evidence or decision** — Exercise empty, assessed, corrected, stale and denied states. Never infer a confirmed incident.

- [ ] **[#36 · Usability and speed](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_WORKBENCH_PRD.md#L240)** — Check keyboard access, focus, announcements, contrast, error recovery and responsive layouts. Measure page and preflight times.
  - **Local check** — On a declared test load, target a 95th percentile below two seconds for normal pages and five for preflight. Keep platform results separate.
  - **Baseline** — Verification work · Pilot · Workbench §§13–14, 16
  - **Separate evidence or decision** — Screen-reader and first-time user checks on the target systems. Native Mac testing is tracked separately.

> **First delivery** — Start with items 18, 21 and 22. They expose measurable delays, inaccessible older cases and misleading status text. Add regression tests with the fixes, then complete navigation and first-use checks.

## Browser connections and continuity

An analyst chooses exactly what to share. Keep the ordinary manual capture workflow available while bringing approved multi-tab and scheduled review into the workbench.

- [ ] **[#23 · Multiple tabs](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/workbench.py#L1016)** — Manage separately authorized tabs, reviewed tours and scheduled checks from the case. Preserve the extension’s eight-tab limit.
  - **Local check** — Pair two generated tabs in one session. Stop one without affecting the other. Reject a ninth pairing and expired or changed scope.
  - **Baseline** — Partial · Pilot · WB-002–005, GAB-010
  - **Separate evidence or decision** — Demonstrate two tabs, independent revocation, changed account and expired authority on each supported browser.

- [ ] **[#24 · Connection status](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_WORKBENCH_PRD.md#L209)** — Show the account label, page, expiry, allowed operations and last check in both interfaces. Distinguish preview, storage and AI sharing.
  - **Local check** — Exercise pause, stop, sleep, lost replies, a changed page and restart. Show uncertain revocation until the server confirms it. Do not repeat a saved capture.
  - **Baseline** — Partial · Pilot · WB-003, 005, 008, 017 and §11
  - **Separate evidence or decision** — Verify the same result after tab closure, browser sleep, restart, revoked access and lost replies.

- [ ] **[#25 · Separate workstation](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/workbench_browser.py#L47)** — Support the documented read-only workflow with Gabriel on an Ubuntu guest and the browser on another authorized machine. Keep the private default.
  - **Local check** — Exercise a trusted test endpoint with separate client and host contexts. Refuse a wrong certificate or origin. Track the real workstation trial separately.
  - **Baseline** — Partial · Pilot · GAB-041–042, pilot §1
  - **Separate evidence or decision** — Use an authorized VM and separate workstation with verified certificate trust.

- [ ] **[#26 · Certificate renewal](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_TEST_INSTALLATION.md#L37)** — Warn before the 30-day local server certificate expires. Provide controlled renewal with recovery for an interrupted change.
  - **Local check** — Use short-lived test certificates. Verify service identity after renewal, rejection of expired certificates and recovery without disabling trust checks.
  - **Baseline** — Confirmed gap · Operations · GAB-041 and pilot §1
  - **Separate evidence or decision** — An operator must own certificate policy and deployment trust.

- [ ] **[#28 · Source freshness](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/workbench.py#L2812)** — Define a reporting interval per source. Show data age, clock differences and missing intervals separately from browser heartbeats.
  - **Local check** — Feed fresh, delayed, missing and future-dated observations. Distinguish connection health, current data and tested controls.
  - **Baseline** — Confirmed gap · Pilot · GAB-020, WB-012
  - **Separate evidence or decision** — A source owner confirms expected reporting intervals and control evidence.

- [ ] **[#7 · Coverage gaps](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_BROWSER_MONITORING.md)** — Record exactly when browser coverage stops. Test continuity from an optional independent read-only source through a local simulator.
  - **Local check** — Close a tab. Attribute later observations only to their actual source and display the gap. Never imply continuous browser coverage.
  - **Baseline** — Later option · Managed · GAB-039
  - **Separate evidence or decision** — Requires a selected service, permission, operating support and a defined availability target.

- [ ] **[#14 · Extension updates](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/README.GABRIEL_BROWSER_CLIENT.md#L5)** — Prepare a versioned test package, compatibility checks, controlled updates, revocation and rollback.
  - **Local check** — Rehearse an upgrade and rollback in a dedicated profile. Reject incompatible versions and unexpected permissions. Keep distribution approval separate.
  - **Baseline** — Later option · Managed · GAB-019
  - **Separate evidence or decision** — Choose an enterprise or public distribution channel and obtain its required approvals.

> **Consent boundary** — The analyst handles sign-in and verification. A new account, tab or changed document needs a valid grant. The ordinary case connection permits eight manual captures in five minutes. Scheduled sharing requires its own approval.

## An investigation from start to finish

A person can start a read-only investigation without an existing alert, follow the evidence across approved sources and see exactly why Gabriel stopped.

- [ ] **[#4 · Console support](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/console_compatibility.py#L12)** — Describe each supported version, owner, page type, permissions, expected result and rollback procedure. Keep unapproved versions disabled.
  - **Local check** — Run isolated Wazuh and DFIR-IRIS examples. Reject ambiguous accounts, changed layouts and unsupported versions.
  - **Baseline** — Partial · Pilot · GAB-016, WB-021
  - **Separate evidence or decision** — An authorized instance and sign-off per version. Only support versions that pass.

- [ ] **[#5 · Approved searches](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/attack_pattern_runs.py#L284)** — Connect approved existing filters and searches to scoped requests with limits, read-only checks and source receipts.
  - **Local check** — Use a generated service to confirm allowed results and coverage. Refuse unsupported operations, changed accounts and missing approval.
  - **Baseline** — Partial · Pilot · GAB-014
  - **Separate evidence or decision** — Read-only test account for each real console. No unrestricted query execution.

- [ ] **[#6 · Page-by-page review](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/console_orientation.py)** — Join page discovery, reviewed navigation, change detection and receipts. Show unreadable and out-of-scope sections.
  - **Local check** — Exercise the Palo Alto dashboard journey below. Recheck each destination and stop when identity, authority or layout changes.
  - **Baseline** — Partial · Pilot · GAB-013, 043
  - **Separate evidence or decision** — Test against named console versions. Universal dashboard compatibility is outside the pilot.

- [ ] **[#10 · Event identity](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_KNOWLEDGE_GROUNDED_AGENTS_ROADMAP.md#L65)** — Preserve vendor version, event identifier, source, event and collection times, transformations and any lost fields.
  - **Local check** — Replay duplicate, forwarded, contradictory and clock-skewed records. Preserve originals and avoid counting one event as independent evidence.
  - **Baseline** — Partial · Investigation · GAB-022, WB-014
  - **Separate evidence or decision** — Verify semantics using approved sample exports from each chosen source.

- [ ] **[#13 · Forensic results](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L18)** — Import previously collected Velociraptor results and Timesketch timelines through bounded read-only paths.
  - **Local check** — Use generated exports with known totals, missing fields and repeated records. Trace timeline entries back to the input.
  - **Baseline** — Selected option · Investigation · GAB-034
  - **Separate evidence or decision** — Verify chosen versions and data rights. These are two of ten named pilot components.

- [ ] **[#27 · MCP connections](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/mcp_gateway.py#L296)** — Connect approved Model Context Protocol reads to a case and specialist role. Keep a minimized receipt and recheck access before publication.
  - **Local check** — Use a local test endpoint. Verify a cited read, revoked access, an unavailable service and denied write operations.
  - **Baseline** — Partial · Investigation · GAB-027, 034
  - **Separate evidence or decision** — Validate each real endpoint, tool and access policy separately.

- [ ] **[#29 · Case relationships](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/case_graph.py#L65)** — Connect observations, events and proposed identities to the evidence graph. Record time, human confirmation, correction or rejection.
  - **Local check** — Use two cases with a shared label but different entities. Preserve contradictory evidence. Distinguish association from cause.
  - **Baseline** — Partial · Investigation · GAB-022, WB-014
  - **Separate evidence or decision** — Check forwarded copies, ambiguous identities, reused labels and clocks with mixed reliability.

- [ ] **[#30 · Proactive review](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/PRD_GABRIEL_DEFENDER.md#L74)** — Join snapshot selection, approved playbooks, alternative explanations, follow-up questions, case links and reviewer handoff.
  - **Local check** — Complete a no-alert case. Repeat with a missing source or exhausted budget. Save the exact open question and a safe next step.
  - **Baseline** — Partial · Pilot · GAB-021–024, 030
  - **Separate evidence or decision** — Run the complete no-alert journey on a supported console. Keep human sign-in and scope limits.

> **Decision boundary** — Keep all five hunt playbooks versioned. A different authorized member must approve the exact plan before use. An urgent signal requests review. It never establishes an incident or triggers an external change.

## Ten components and one browser trial

These component checks expand the existing work items. Build local import and compatibility paths with generated data. Real support remains specific to an approved product version and access scope.

| Component | What the local test must demonstrate | Items |
| --- | --- | --- |
| [I01 · Wazuh](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L85) | Compare authorized browser alert and endpoint views with known manager and indexer records in the isolated lab. | 4–6 |
| [I02 · DFIR-IRIS](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L94) | Read approved incident context and draft a handoff inside the case. Confirm there are no external edits. | 4–6 |
| [I03 · Suricata](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L86) | Import generated EVE JSON records. Retain timestamps, source identity and unsupported fields. | 10 |
| [I04 · Zeek](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L87) | Link supplied connection, DNS and TLS records without merging events that only share a label. | 10, 29 |
| [I05 · osquery](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L88) | Import results of already approved query packs. Preserve collection time, version and missing hosts. | 10 |
| [I06 · Sigma and pySigma](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L89) | Translate supported local drafts against a pinned parser and compare expected results. Flag unsupported expressions. | 9 |
| [I07 · Velociraptor](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L90) | Read previously collected results and preserve the link to each artifact. Never start endpoint collection. | 13 |
| [I08 · Timesketch](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L91) | Import timeline events with their original timestamps and references. Leave the source timeline unchanged. | 13, 29 |
| [I09 · Plaso](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L92) | Process authorized sample artifacts under resource limits. Preserve parse failures and link timeline entries to inputs. | 10 |
| [I10 · Autopsy and The Sleuth Kit](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L93) | Import exported forensic findings. Keep the supporting references separate from the examiner’s interpretation. | 10 |

### [P01 · Palo Alto browser journey](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_BROWSER_INVESTIGATION_EXECUTOR.md#L71)

Use generated dashboard and log pages first. An analyst selects an already signed-in tab and authorizes specific sections. Gabriel follows approved read-only routes, verifies the account and page after each move, and cites observed changes. Stop on lost scope or a sign-in challenge. Record unreadable sections. The real product and version require a separately authorized trial.

## AI, specialist tools and learning

The local investigation remains useful with no model access. Exercise provider behavior with controlled test doubles and keep all production routes disabled until independently approved.

- [ ] **[#1 · Supervised AI](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/model_routes.py#L19)** — Connect case chat, Hermes planning, specialist rounds, source receipts, review and saved reports. Explain every blocked step.
  - **Local check** — Simulate a complete run, one failed role and a missing key. Retain valid results, identify omissions and prove an unapproved route sends nothing.
  - **Baseline** — Approval needed · Pilot · GAB-029, WB-009
  - **Separate evidence or decision** — Independent model approval and an authorized provider account for actual use.

- [ ] **[#2 · NVIDIA route](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/model_worker.py#L72)** — Finish direct NVIDIA transport and checks for entitlement, funding, model identity, usage and privacy beyond storing a key.
  - **Local check** — Use simulated replies for approved and denied cases. Refuse unknown prices or incomplete entitlement. Keep actual provider testing separate.
  - **Baseline** — Partial · Pilot option · GAB-029
  - **Separate evidence or decision** — A funded, authorized test account, confirmed terms and independent approval.

- [ ] **[#3 · Model fallback](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/model_routes.py#L82)** — Require the same task quality, residency, privacy, approval and budget checks on every alternative route.
  - **Local check** — Simulate an outage and an ineligible fallback. Hold any unresolved cost, explain the pause and prevent hidden retries or weaker settings.
  - **Baseline** — Partial · Pilot option · GAB-029, 044
  - **Separate evidence or decision** — A separately qualified backup configuration and approved provider terms.

- [ ] **[#12 · Reviewed references](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_SPECIALIST_SKILL_EXPANSION.md#L379)** — Attach versioned, locally approved knowledge to case claims. Record the source, date, rights and limits of defensive mappings.
  - **Local check** — Use approved sample references and reject expired or withdrawn material. Keep a recommendation distinct from an installed control.
  - **Baseline** — Partial · Investigation · GAB-027, 031–033
  - **Separate evidence or decision** — Rights to the material, domain review and independent quality checks.

- [ ] **[#31 · Lessons from outcomes](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/PRD_GABRIEL_DEFENDER.md#L84)** — Compare a later verified outcome with the original assessment. Record remaining risk. Offer a cited correction for human review, with expiry and withdrawal.
  - **Local check** — Correct a mistaken finding. Show that dismissal, simulator data and an unreviewed model answer cannot become trusted facts.
  - **Baseline** — Partial · Investigation · GAB-031–032
  - **Separate evidence or decision** — Analysts verify that dismissals and test cases cannot become trusted facts or change permissions automatically.

- [ ] **[#32 · Shorter model inputs](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L57)** — Keep raw evidence local. Send only authorized fields, relevant changes and bounded summaries with source links.
  - **Local check** — Compare original and reduced inputs for decisive details, conflicts, gaps and source references. Record size and cost. Stop if meaning would be lost.
  - **Baseline** — Partial · Pilot · GAB-044–045, pilot §4
  - **Separate evidence or decision** — Independent privacy and meaning review plus actual latency and cost measurements.

- [ ] **[#33 · Skill evidence](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_SPECIALIST_SKILL_EXPANSION.md#L10)** — Link each skill to its version, owner, typed inputs, approved sources, constraints, test results, review history and remaining limitations.
  - **Local check** — Check all 260 records and 21 supporting tools. Report missing evidence by skill and verify denial of a wrong-role request. See the specialist roster below.
  - **Baseline** — Partial · Investigation · GAB-027, 033, skill specification §§2–3
  - **Separate evidence or decision** — Independent review per enabled skill and exact configuration. A generated test cannot sign off quality.

> **Spending rules** — Preserve the $20 monthly envelope and existing default limits of $18 per month, $0.50 per UTC day and $0.05 per investigation. Retries share the same budget. A saved key or a passing simulation never authorizes a paid call.

## All 13 specialist views

Each role has 20 local catalog skills. Verify all 260 entries and 21 supporting tools. The local plan can cover all 13 roles. Hermes is a separate supervisor that can select up to four roles in an approved model run.

| Specialist | Skills | Example of a required review check |
| --- | --- | --- |
| [Telemetry health](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L8) | 20 | Expose missing, late or unreliable sources even when the tab is connected. |
| [Alert triage](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L228) | 20 | Compare repeated alerts with a benign explanation and preserve dissent. |
| [Incident scoping](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L448) | 20 | Trace the proposed scope to cited accounts and systems. Flag identity uncertainty. |
| [Threat intelligence](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L668) | 20 | Check indicator expiry and separate reported associations from confirmed facts. |
| [Threat hunting](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L888) | 20 | Test an approved hypothesis and stop when a required source is absent. |
| [Digital forensics and evidence](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L1108) | 20 | Check stored evidence and custody. Distinguish integrity from origin authenticity. |
| [Detection engineering](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L1328) | 20 | Compare recorded outcomes with expected results. Surface misses and false alarms. |
| [Exposure and vulnerability](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L1548) | 20 | Show the supplied reachability and mitigation evidence behind the priority. |
| [Identity and access](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L1768) | 20 | Distinguish observed identity changes from a verified authorization decision. |
| [Cloud, containers and supply chain](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L1988) | 20 | Cite reported settings, permissions and component changes with their limitations. |
| [Response and remediation](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L2208) | 20 | Assess proposed dependencies and rollback readiness without dispatching an action. |
| [Recovery and learning](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L2428) | 20 | Compare a recorded recovery with its target. Require human review before reuse. |
| [Malware, memory and exploit analysis](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json#L2648) | 20 | Review only supplied metadata, custody and reported indicators. Never execute samples or infer a full memory examination. |

> **Item 33** — Keep the role, skill version, source evidence, limits, uncertainty and review result together. Cover valid, missing, stale, conflicting and unauthorized inputs. All 260 entries started unevaluated. Local tests cannot grant production qualification.

[Skill catalog](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/skill_roadmap.json) · [Tool assignments](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/investigation_tools.py) · [Role contracts](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/specialist_contracts.py)

## Operations, identity and records

Keep local reviews, evidence custody and administrative decisions auditable. Build and test optional services with private substitutes. Real delivery and managed operation require separate decisions.

- [ ] **[#8 · Notifications](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/operations.py#L61)** — Extend local reminders with an optional delivery queue, minimal message content, acknowledgment and duplicate handling.
  - **Local check** — Use a local receiver. Test late, repeated and failed delivery. Keep on-screen alerts available when the receiver is unavailable.
  - **Baseline** — Later option · Operations · GAB-024, WB-013
  - **Separate evidence or decision** — An approved channel, recipients, escalation policy and staffing.

- [ ] **[#9 · Detection changes](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/detection_proposals.py)** — Check proposed rules against versioned local test engines and expected outcomes. Keep proposal approval separate from rollout.
  - **Local check** — Replay positive and benign cases, flag unsupported syntax and disclose misses. Verify no rule reaches a live service.
  - **Baseline** — Separate stages · Investigation · GAB-035
  - **Separate evidence or decision** — Deployment to a live system requires separate change authority and independent outcome checks.

- [ ] **[#11 · Control mapping](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/gabriel/identity/workbench.py#L2328)** — Connect controls to cited evidence and distinguish reported, observed, tested, stale and unknown states.
  - **Local check** — Compare a configured control with one that has current test evidence. Separate missing proof from incident urgency. Require a basis for compliance claims.
  - **Baseline** — Partial · Pilot · GAB-020, 026
  - **Separate evidence or decision** — The organization selects a framework and validates findings. No automatic compliance certification.

- [ ] **[#15 · Provider statements](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_MODEL_BUDGET.md#L11)** — Reconcile reservations and recorded usage with provider statements. Preserve historical spending and unresolved charges.
  - **Local check** — Use generated invoices with duplicate, delayed, missing and changed-price entries. Confirm totals remain consistent across a restart.
  - **Baseline** — Partial · Operations · GAB-045, WB-016
  - **Separate evidence or decision** — Actual statements and an accountable billing owner. Automatic invoice import is an implementation option.

- [ ] **[#16 · External copies](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_TEST_INSTALLATION.md#L72)** — Track exports, archive owners, holds, disposal evidence and exceptions against the current retention policy.
  - **Local check** — Reconcile an older archive after a hold or removal. An owner declaration cannot establish independent deletion of another copy.
  - **Baseline** — Partial · Operations · GAB-046, WB-020
  - **Separate evidence or decision** — External custodians must supply evidence of disposal or retention. Gabriel cannot guarantee deletion of unmanaged copies.

- [ ] **[#17 · Owner recovery](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PRODUCTION_SIGN_IN_ACCEPTANCE.md#L11)** — Implement and rehearse a controlled recovery process with independent checks, time-limited access and an audit record.
  - **Local check** — Use an isolated organization. Exercise expiry, revocation and a failed recovery. Do not add a silent password fallback.
  - **Baseline** — Partial · Operations · WB-019
  - **Separate evidence or decision** — Organization-approved identity and recovery policy, named custodians and a witnessed exercise.

- [ ] **[#34 · Team access](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PRODUCTION_SIGN_IN_ACCEPTANCE.md#L18)** — Complete session revocation, role changes and concurrent use with a simulated organization identity provider.
  - **Local check** — Disable one user during active work. Check revocation timing, unaffected colleagues, sign-in failure and provider outage.
  - **Baseline** — Partial · Operations · WB-019
  - **Separate evidence or decision** — Real identity provider, MFA assurances, recovery owner and independent authorization review.

- [ ] **[#35 · Managed operations](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/PRD_GABRIEL_DEFENDER.md#L60)** — Define and test per-organization resource limits, service health, incident owners and rollout procedures for a declared workload.
  - **Local check** — Run concurrent synthetic organizations. Confirm separate data and quotas, bounded overload and recovery. Defer real hosting decisions.
  - **Baseline** — Later option · Managed · Original PRD R4 and C11
  - **Separate evidence or decision** — Only required for a managed service. Operators must approve capacity and support commitments.

> **Review authority** — An eligible handoff can alert owners and admins without transferring the assigned reviewer’s authority. Test urgent, elevated, routine, overdue and unavailable-reviewer cases. Keep external paging off during local tests.

## How to close the engineering goal

Use one record per register item, with separate local and external decisions. Preserve the test, source and artifact links when work moves between revisions.

- [ ] **[#37 · Recovery and release](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/PRD_GABRIEL_DEFENDER.md#L323)** — Measure backup age and restore duration. Rehearse interrupted upgrade, key recovery, fresh restore and rollback. Verify image and extension versions.
  - **Local check** — Compare restored counts, digests and permissions. Prove old sessions, grants and leases are retired. Record data loss, timings, workload and exceptions.
  - **Baseline** — Verification work · Operations · GAB-039–041 and original PRD §§13–14
  - **Separate evidence or decision** — Ratify service targets, rehearse the real deployment and obtain independent sign-off before rollout.

- [ ] **[#38 · Accurate records](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_SPECIALIST_SKILL_EXPANSION.md#L351)** — Correct outdated schema references and the 14 specialist checklist entries that conflict with the implemented metadata reviews.
  - **Local check** — Compare the guides to the application version, migrations and skill catalog. Publish an updated register, setup instructions and limitations with the tested code.
  - **Baseline** — Documentation · Pilot · WB-011, GAB-027
  - **Separate evidence or decision** — Documentation work only. The 14 checks do not require reimplementation.

### 1. Record the change

For each ID, record its baseline, code or document change, commit, reviewer, expected result and observed result. Link evidence for behavior already present instead of rebuilding it.

### 2. Verify the behavior

Use the project’s container checks for the affected components. Exercise allowed, denied and interrupted paths. Run the relevant database, browser, upgrade, recovery and Linux AMD64 and ARM64 checks on the final revision.

### 3. Publish the evidence

Push the reviewed branch to GitHub. Record the source and tested merge revision, workflow runs, image IDs, artifact hashes and skipped checks with reasons. Update the pull request and implementation register. Never treat an unrun required check as a pass.

### 4. Decide what is complete

Mark each local result Open, In progress, Blocked or Verified. Give every blocked item a specific reason and next action. Record external acceptance separately as Pending, Accepted or Outside this phase. Keep release and feature activation decisions with the authorized owners.

### Save a checkpoint after each delivery

At each handoff, save the last verified commit, completed IDs, open ID, exact next check and outstanding evidence. Resume from that record. An inaccessible vendor account blocks its live trial only. A local implementation gap still needs engineering.

Copy this row for each item as work begins. Store each test result with its supporting evidence.

| Item | Local status | Tested revision | Review and evidence | Next check or blocker | External decision |
| --- | --- | --- | --- | --- | --- |
| #18 | Open | — | — | Measure the current delay for new, updated and removed runs. | Pending |

[PR and revision history](https://github.com/emporiumtrading/gabriel/pull/192) · [Build checks](https://github.com/emporiumtrading/gabriel/pull/192/checks) · [Installation and recovery](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_TEST_INSTALLATION.md)

## What still needs independent evidence

Keep these decisions visible after local engineering closes. A pending real-world trial does not stop unrelated work. No deployment, production activation or release approval follows from this document.

| Decision | Evidence required outside the local build |
| --- | --- |
| [A1 · Analyst review](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_MODEL_CORPUS_REVIEW.md#L5) | Review the 60 draft scenario families, confirm data rights and seal independent holdout cases. Review the 24 development answers separately. The two sets serve different purposes. |
| [A2 · Model and skill quality](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/PRD_GABRIEL_DEFENDER.md#L311) | Independently assess each intended model, role, tool and fallback configuration using unseen cases. Record missed threats, false escalations, abstentions and original evidence. |
| [A3 · Privacy and security](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_WORKBENCH_PRD.md#L223) | Review the deployed boundaries for organizations, roles, exports, hostile content, credentials, browser permissions, consent and model data handling. |
| [A4 · Supported platforms](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md#L105) | Confirm Chrome and Brave on the intended Linux, Windows and macOS combinations. Track native Mac testing separately. Linux ARM64 results cover only Linux. |
| [A5 · Operator experience](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_WORKBENCH_PRD.md#L44) | Observe first-time setup, screen-reader use, pairing and recovery. Measure the target of at least 95% pairing success and the proposed 25% time saving without worse critical misses. |
| [A6 · Service operation](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/PRD_GABRIEL_DEFENDER.md#L353) | Confirm support coverage, real identity settings, source versions, actual invoices, external copies and site recovery. Proposed targets are at most 15 minutes of data loss and four hours to restore. |
| [A7 · Release decision](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/PRD_GABRIEL_DEFENDER.md#L331) | Obtain staging acceptance and release approval for the exact artifacts. Verify the deployed versions, repeat critical checks and record the agreed observation period and rollback decision. |

### Separate response phase

GAB-036 covers approval of an exact external action. GAB-037 covers verifying and reconciling its result. GAB-038 covers stopping dispatch. WB-022 covers the external response workflow. Planning and local review remain available. This goal grants no authority to implement or run live response, change third-party systems or release Gabriel.

[D1 · GAB-036](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/PRD_GABRIEL_DEFENDER.md#L153) · [D2 · GAB-037](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/PRD_GABRIEL_DEFENDER.md#L154) · [D3 · GAB-038](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/PRD_GABRIEL_DEFENDER.md#L155) · [D4 · WB-022](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_WORKBENCH_PRD.md#L169)

## Source documents

- [Original product requirements](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/PRD_GABRIEL_DEFENDER.md)
- [Workbench requirements](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_WORKBENCH_PRD.md)
- [Pilot decisions](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_PILOT_DECISIONS.md)
- [Implementation register](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_IMPLEMENTATION_REVIEW.md)
- [Browser requirements](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_BROWSER_INVESTIGATION_EXECUTOR.md)
- [Skill specification](https://github.com/emporiumtrading/gabriel/blob/1c03763f50260a84550e78f04b840ef9906fe0ea/docs/readmes/GABRIEL_SPECIALIST_SKILL_EXPANSION.md)
