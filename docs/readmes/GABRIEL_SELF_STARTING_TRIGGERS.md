# Self-starting triggers within approved scope

Gabriel can start read-only analysis when something it is already allowed to
see changes. It never widens its own access.

## Fixed triggers

- A scheduled capture on an approved tab changes.
- A new alert or case row appears in captured table facts.
- Telemetry health reports a stale tab, a gap or a lost lease.
- Specialists disagree, or a referred question is still unanswered.
- A reviewed memory reference expires or is corrected.

Page text cannot add trigger kinds, URLs, tools or leases. Injection signals
flag the content for review. Deterministic policy decides.

A successful approved browser capture evaluates the changed-capture trigger
for that open case. The start is recorded for review. It does not widen
scope or authorize an external action.

## Controls

Stop and Pause end automatic starts. Each open case has a bounded start budget
that persisted controls enforce. Every automatic start is written to
`trigger_starts` and the audit trail. Closed cases cannot record new starts.
Any later action remains a proposal for a human.

## Patterns borrowed, autonomy not adopted

Vigil SOC's rule that a system may only lower its own autonomy, and that only
humans can raise it, matches Gabriel. Vigil's response agents and
human-on-the-loop posture are not adopted. The Agentic Threat Hunting
Framework Learn-Observe-Check-Keep record shape is used later for hunt memory;
its external research agents are not.
