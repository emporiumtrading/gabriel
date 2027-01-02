# Workbench journeys for the upgrade

These journeys describe how an analyst uses the upgraded Workbench. They stay
inside approved tabs, leases and human review.

## Alert triage

1. Open Cases and choose the investigation.
2. Check Browser health for stale tabs or lost leases.
3. Open Self-starting triggers to see this case's recorded read-only starts,
   pause state and remaining budget.
4. Read Injection warnings for this case's captured page text before trusting it.
5. Record findings in Specialist assessments. No console action is taken.

## Start a case from a question

1. Create a case with the investigation question.
2. Connect only approved tabs.
3. Use Chat with Gabriel for an evidence-linked answer.
4. Open Situation picture to see this case's observations and coverage gaps.
   Hypotheses stay separate and are not invented for an empty case.

## Cross-console correlation

1. Pair up to eight approved tabs.
2. Open Situation picture and compare tab coverage, contradictions and gaps.
3. Treat matching labels as correlation candidates, not independent proof.

## Review specialist disagreements

1. Open Live activity and Specialist assessments.
2. If specialists disagree, the trigger list offers a read-only re-review.
3. Keep contradictions visible until an analyst records a decision.

## Approve memory

1. Open Memory review.
2. Approve or reject each proposal. Unreviewed memory is not reused.
3. Expired or corrected references can offer a new read-only review.

## Handoff

1. Download the sanitized case report.
2. Include situation-picture limits, trigger history and injection warnings.
3. Qualification status stays separate from case findings.

## Design rationale

The Workbench already leads with the case question, evidence and human review.
The upgrade adds four review surfaces rather than a new autonomy console:

- Knowledge shows pinned versions and vocabulary matches.
- Triggers show why a read-only review was offered.
- Situation picture keeps observations, hypotheses and contradictions apart.
- Injection warnings make untrusted page text visible before it is trusted.

Tokens, contrast and focus styles reuse the existing Workbench CSS. New tables
and lists remain keyboard reachable, and status text is not color-only.
Mobile layout keeps the existing stacked navigation and 44px targets.
