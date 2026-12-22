<p align="center">
  <img src="docs/assets/gabriel/constellation.svg" width="100%" alt="Gabriel — The Defender. A gold winged shield above a map of connected observations.">
</p>

<h1 align="center">Follow the evidence across security consoles</h1>

<p align="center">
  <strong>Gabriel is a self-hosted investigation workbench for blue teams.</strong><br>
  Start with an alert or a question. Collect approved observations and encrypt the evidence.<br>
  Leave the next analyst a timeline they can check, down to the source.
</p>

<p align="center">
  <a href="#inside-gabriel"><strong>Product tour</strong></a> &nbsp; · &nbsp;
  <a href="#one-case-two-consoles"><strong>Example case</strong></a> &nbsp; · &nbsp;
  <a href="#how-gabriel-works"><strong>Architecture</strong></a> &nbsp; · &nbsp;
  <a href="#private-docker-setup"><strong>Setup</strong></a> &nbsp; · &nbsp;
  <a href="#field-guide"><strong>Documentation</strong></a>
</p>

[![Gabriel case workspace with assignment, evidence, timeline, specialist assessments and investigation questions](docs/assets/gabriel/screenshots/case-workspace.png)](docs/assets/gabriel/screenshots/case-workspace.png)

<p align="center"><em>Case workspace · Actual interface with generated lab data</em><br>
<a href="docs/assets/gabriel/PHOTO_GALLERY.md">Browse the complete gallery</a> &nbsp; · &nbsp; <a href="docs/assets/gabriel/screenshots/manifest.json">Capture details</a></p>

> **R1 is in automated engineering verification.** Human testing and production deployment remain on hold. External response stays disabled. The screenshots show synthetic cases. Live console compatibility and AI model quality still require independent verification.

## One case, two consoles

**Did a second system see the same sign-in, or did it just receive a copy?**

Imagine the morning shift finds a sign-in outside the usual window. A second console shows a matching entry. The account name looks familiar, the clocks disagree, and one view stops just before the event. Counting both entries as independent evidence could turn a routine maintenance action into an unnecessary escalation.

<img src="docs/assets/gabriel/case-path.svg" width="100%" alt="Investigation path from scope and approved tabs to source records, five local reviews and a cited case brief">

| What the analyst needs | How Gabriel helps |
| --- | --- |
| **Where did this come from?** | Keep the original observation and the forwarded copy. Where a supplied record explicitly identifies a forwarded duplicate, count the event once and retain both source references. |
| **Could this be routine?** | Record the maintenance explanation alongside the suspicious interpretation. Ask which change record or account owner could distinguish them. |
| **What did we miss?** | Mark the gap in the second console. Keep uncertain identity matches and conflicting times visible in the case. |
| **What needs attention now?** | Flag urgent findings for review. Keep the evidence, alternate explanation, open question and next owner together. |

> **Example handoff · generated scenario**<br>
> The second entry cites the original sign-in. We have one event and two records. The second console has a coverage gap, so it cannot tell us what happened immediately beforehand. Check the maintenance window and confirm the account owner before closing the case.

This example illustrates the intended review workflow. Use the approved browser tab for your case. No Wazuh installation, account or agent is required. The [console labs](docs/readmes/GABRIEL_PILOT_DECISIONS.md) cover generated pages and DFIR-IRIS, with Wazuh available by request. Compatibility with an authenticated deployment remains open.

## Inside Gabriel

The following tour uses captured Workbench screens. Select any image for the full-resolution view. The [desktop and mobile gallery](docs/assets/gabriel/screenshots/README.md) and [investigation gallery](docs/assets/gabriel/actions/README.md) include capture details.

### 01  ·  Open a case before an alert arrives

A quiet queue can still leave an important question unanswered. Open a case around a specific asset, account or time window. Record who owns the question and what evidence would resolve it. An incoming alert can also start the investigation or continue an existing case.

[![Investigation queue with a generated open case and its update time](docs/assets/gabriel/screenshots/investigations.png)](docs/assets/gabriel/screenshots/investigations.png)

### 02  ·  Choose the smallest useful check

The analyst selects a permitted local tool and supplies the evidence it needs. A log review can return a finding tied to the source artifact. The case keeps the result and its custody record so a colleague can inspect the basis of the finding later.

<table>
<tr>
<td width="50%" valign="top">
<a href="docs/assets/gabriel/actions/select-investigation-tool.png"><img src="docs/assets/gabriel/actions/select-investigation-tool.png" alt="Specialist and tool selector with a source evidence field"></a>
<strong>Choose the check</strong><br>Match the specialist and tool to the question. Review the selected evidence before the tool runs.
</td>
<td width="50%" valign="top">
<a href="docs/assets/gabriel/actions/verified-tool-findings.png"><img src="docs/assets/gabriel/actions/verified-tool-findings.png" alt="Evidence and custody screen with the result of a local log review"></a>
<strong>Inspect the result</strong><br>Open the stored result and compare it with the original observation before relying on it.
</td>
</tr>
</table>

### 03  ·  See where the specialists disagree

Start with five roles from the wider specialist roster. Each starts from a bounded set of evidence. A missing source can change the assessment or leave a question unanswered.

| Role | Question it brings to the case |
| --- | --- |
| **Telemetry health** | Which sources were visible for the time window, and where did coverage stop? |
| **Alert triage** | What deserves immediate review? What could explain the observation benignly? |
| **Incident scoping** | Which accounts or assets can we link confidently? Which matches are uncertain? |
| **Threat intelligence** | Which observations support a known pattern, and which contradict it? |
| **Threat hunting** | What narrow follow-up could test the hypothesis even if no alert fired? |

[![Specialist assessment with separate sections for observations, hypotheses and contradictions](docs/assets/gabriel/screenshots/specialist-assessments.png)](docs/assets/gabriel/screenshots/specialist-assessments.png)

These local assessments use fixed decision rules. Gabriel also has a [wider specialist roster](docs/readmes/GABRIEL_TWELVE_SPECIALISTS.md) and [model-assisted workflows](docs/readmes/GABRIEL_SPECIALIST_AGENTS.md). A configured provider key alone cannot activate an unqualified route.

### 04  ·  Hand over the reasoning

A useful handoff answers three questions. What did we observe? What is still uncertain? Who owns the next check? Put those answers beside the timeline and the record of how the evidence entered the case.

<table>
<tr>
<td width="50%" valign="top">
<a href="docs/assets/gabriel/screenshots/case-provenance.png"><img src="docs/assets/gabriel/screenshots/case-provenance.png" alt="Case provenance view listing record types, identifiers and supporting metadata"></a>
<strong>Trace a claim</strong><br>Follow the record back to its source and inspect the chain of custody.
</td>
<td width="50%" valign="top">
<a href="docs/assets/gabriel/actions/analyst-next-actions.png"><img src="docs/assets/gabriel/actions/analyst-next-actions.png" alt="Assignment and investigation questions including a possible approved mitigation"></a>
<strong>Leave the next question</strong><br>Assign ownership and record the missing fact that would change the decision.
</td>
</tr>
</table>

### 05  ·  Decide what carries forward

A previous case can help explain a familiar pattern. It can also be wrong. Gabriel keeps a proposed reference separate from a reviewed one. A reviewer can correct or forget a reference, and later investigations must recheck that it is still eligible.

<table>
<tr>
<td width="50%" valign="top">
<a href="docs/assets/gabriel/actions/review-before-learning.png"><img src="docs/assets/gabriel/actions/review-before-learning.png" alt="Review a proposed sign-in reference, record a decision or forget it"></a>
<strong>Review before reuse</strong><br>Decide whether context from this case belongs in future investigations.
</td>
<td width="50%" valign="top">
<a href="docs/assets/gabriel/screenshots/spending-controls.png"><img src="docs/assets/gabriel/screenshots/spending-controls.png" alt="AI spending view showing daily and monthly limits and recorded usage"></a>
<strong>Keep spending visible</strong><br>Compare recorded usage with configured limits. Actual provider billing still requires reconciliation.
</td>
</tr>
</table>

### 06  ·  Pick up the thread on a smaller screen

<p align="center">
<a href="docs/assets/gabriel/screenshots/mobile-case.png"><img width="32%" src="docs/assets/gabriel/screenshots/mobile-case.png" alt="Narrow browser layout of a generated case with navigation and review status"></a>
&nbsp; &nbsp; &nbsp;
<a href="docs/assets/gabriel/actions/mobile-analyst-review.png"><img width="32%" src="docs/assets/gabriel/actions/mobile-analyst-review.png" alt="Narrow browser view of the assignment and open investigation questions"></a>
</p>

<p align="center"><em>Case overview &nbsp; · &nbsp; Assignment and questions</em></p>

These captures show the responsive web layout. Device qualification and mobile console control are outside what these screenshots demonstrate.

<details>
<summary><strong>Design studio · Three proposed workflows</strong></summary>

These are design concepts. They illustrate possible future interactions and do not establish working controls, automation or authorization to act.

**Preflight.** Check the selected accounts, sites, permissions and limits before a session begins.

![Design concept for a preflight review](docs/assets/gabriel/actions/preview-preflight.png)

**Specialist coordination.** See which specialist is working, what evidence they have and which decisions are waiting.

![Design concept for supervisor assignments](docs/assets/gabriel/actions/preview-specialists.png)

**Response review.** Inspect a proposed response, its rationale and the decision it would require. R1 does not carry out the proposal.

![Design concept for response review with execution disabled](docs/assets/gabriel/actions/preview-response.png)

[View the source of the offline interactive concept](docs/demos/gabriel-action-workflow.html)

</details>

## How Gabriel works

**Can the team investigate with external AI turned off?** Yes. The Workbench can store evidence, run local checks and prepare a cited handoff. The dotted path shows the checks required before any optional model request.

<img src="docs/assets/gabriel/evidence-flow.svg" width="100%" alt="Approved observations enter the private Workbench for encrypted storage, local review and handoff. Optional AI requires consent, minimized data, a qualified route and available budget.">

| Boundary | What happens there |
| --- | --- |
| **Browser companion** | The operator signs in, selects a tab and grants a time-limited scope. Scheduled review, navigation and AI sharing each have additional controls. A visible page is a partial observation. A connected tab cannot establish uninterrupted coverage. |
| **Private Workbench** | The local HTTPS interface ties a question to an organization, case, owner and approved sources. Access depends on the caller’s role. |
| **Evidence store** | Encrypted artifacts, integrity checks and custody records support the timeline and report. Retention policies and holds govern what can be removed. |
| **Investigation services** | Bounded tools inspect case evidence. Local reviews can flag disagreements or stop when the input is insufficient. Findings remain available for review. |
| **Optional AI** | Separate consent, data minimization, route qualification and spending limits apply. Local investigation remains useful with model dispatch disabled. |

### What stays under operator control?

- **Sign-in and scope.** The browser companion works with explicitly paired tabs. The operator signs in to the console and checks the site, account and time limit. Keep credentials and session tokens out of shared observations.
- **Observation.** Manual capture and scheduled review have different scopes. For an approved schedule, Pause suspends observation and Stop ends the session. A stale or incomplete view must be treated as a gap.
- **Action.** Gabriel can prepare a local draft or surface an investigation lead. The defensive workbench does not isolate a host, disable an account or execute a proposed response.

Read the [browser permission model](docs/readmes/README.GABRIEL_BROWSER_CLIENT.md), [case workflow](docs/readmes/README.GABRIEL_CASE_WORKFLOW.md) and [reviewed memory rules](docs/readmes/GABRIEL_REVIEWED_AI_MEMORY.md).

## Private Docker setup

For authorized, isolated engineering environments with generated data. Use a clean checkout, a supported POSIX host, Python 3.9 or later and Docker Engine or Desktop with Compose v2. Keep the private installation directory outside this repository.

```bash
python3 tooling/scripts/gabriel_install.py preflight "$HOME/gabriel-private-test"
```

Preflight checks prerequisites before creating an installation. The [installation and recovery guide](docs/readmes/GABRIEL_TEST_INSTALLATION.md) covers the local certificate, one-time owner enrollment, backup, key custody and restore.

<details>
<summary><strong>Fresh installation commands for an isolated lab</strong></summary>

Use a new directory. Preserve any existing installation and its original keys.

```bash
python3 tooling/scripts/gabriel_install.py prepare "$HOME/gabriel-private-test"
python3 tooling/scripts/gabriel_install.py initialize "$HOME/gabriel-private-test" --organization 'My private lab' --username owner
python3 tooling/scripts/gabriel_install.py open "$HOME/gabriel-private-test"
```

The owner password is entered privately. Follow the guide to trust only this installation’s generated CA in a dedicated browser profile. Keep the single-use ticket and credentials out of issues, screenshots and logs.

</details>

## Field guide

| I want to… | Start here |
| --- | --- |
| Understand the product | [Workbench guide](docs/readmes/README.GABRIEL_WORKBENCH.md) · [Pilot decisions](docs/readmes/GABRIEL_PILOT_DECISIONS.md) |
| Understand what the browser can see | [Browser capability status](docs/readmes/GABRIEL_BROWSER_CAPABILITY_STATUS.md) · [Browser AI detection](docs/readmes/GABRIEL_BROWSER_AI_DETECTION.md) |
| Inspect how judgments are formed | [Specialist contracts](docs/readmes/README.GABRIEL_SPECIALISTS.md) · [Assessment activity and novel behavior](docs/readmes/GABRIEL_PENTEST_DETECTION.md) |
| Assess readiness | [Requirement status](docs/readmes/GABRIEL_REQUIREMENT_STATUS.md) · [Offline evaluation](docs/readmes/GABRIEL_PHASE_C.md) |
| Contribute safely | [Contributing](CONTRIBUTING.md) · [Security policy](SECURITY.md) · [Operational notice](DISCLAIMER.md) |

<details>
<summary><strong>Development and automated checks</strong></summary>

Application code lives in [gabriel/](gabriel/). Deployment definitions use the `compose.gabriel*.yml` naming convention. Run the matching Docker checks. Host pytest does not reproduce the project’s isolated environment.

```bash
./gabriel.sh identity-test /absolute/private/identity-evidence
./gabriel.sh test /absolute/private/runtime-evidence
bash tooling/scripts/gabriel_browser_check.sh /absolute/private/browser-evidence
```

Use only generated or rights-cleared data. Keep credentials and real customer telemetry out of commits.

</details>

## License and provenance

[MIT license](LICENSE) · [Upstream notices](UPSTREAM-NOTICES.md) · [Third-party licenses](THIRD-PARTY-LICENSES.md)

Gabriel retains the attribution and compatibility identifiers of its upstream components. The packaged defensive runtime excludes the historical offensive tooling.

<p align="center"><img src="docs/assets/gabriel/mark.svg" width="58" alt=""><br><a href="#inside-gabriel">Back to the tour ↑</a></p>
