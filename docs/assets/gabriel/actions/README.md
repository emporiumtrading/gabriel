# From a question to a finding

[Back to Gabriel](../../../../README.md) · [Workbench tour](../screenshots/README.md) · [Capture manifest](manifest.json)

Five Workbench captures follow a local investigation using generated evidence, a temporary PostgreSQL database and the isolated log parser. The three images under [Design concepts](#design-concepts) illustrate proposed interactions. No customer telemetry, provider credentials or paid inference were used.

## Choose a permitted tool

Which input could answer the case question? The specialist and tool selector brings that choice next to the evidence field. The selected artifact defines what the local check can inspect.

![Specialist, tool and input evidence fields in the case workspace](select-investigation-tool.png)

## Check the source behind the finding

The log review produces a stored result. Open its evidence record to check the observed values before treating a pattern as an incident.

![Encrypted local log review in the evidence and custody view](verified-tool-findings.png)

## Give the next check an owner

The example asks what needs verification before considering containment. Record a benign explanation and who can confirm it. That makes the unresolved question clear at handoff.

![Case assignment and follow-up questions](analyst-next-actions.png)

## Review what the organization remembers

A reference may help interpret another sign-in later. Decide whether to approve it for reuse, leave it pending or forget it. Changes to eligibility can affect future reviews.

![Reference review with a decision selector and a forget control](review-before-learning.png)

## Revisit the question on mobile

<p align="center"><a href="mobile-analyst-review.png"><img src="mobile-analyst-review.png" width="340" alt="Responsive layout showing the open investigation questions"></a></p>

## Design concepts

The next three screens are illustrative. They capture design intentions for a future supervised workflow. No button in these images grants permission or performs a response.

[Offline walkthrough source](../../../demos/gabriel-action-workflow.html) · Open the HTML file from a local checkout to switch among the proposed views without a network connection.

### Check scope before starting

![Design concept showing the selected consoles, permissions and review limits](preview-preflight.png)

### Follow specialist assignments

![Design concept showing progress, evidence and an unresolved decision](preview-specialists.png)

### Review a proposal

![Design concept for reviewing a recommendation with execution disabled](preview-response.png)

[Return to the full gallery ↑](../PHOTO_GALLERY.md)
