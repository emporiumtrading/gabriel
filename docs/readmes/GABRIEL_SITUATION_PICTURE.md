# Situation picture, OCSF alignment and export adapters

## Situation picture

`situation_picture.build` rebuilds a case-scoped view from verified
observations. Observations, normalized assertions, analyst-validated facts,
hypotheses and contradictions stay separate. The picture is rebuildable from
the evidence store and is never a second source of truth.

Graphiti is not packaged. Its LLM entity extraction can invent facts, and a
graph backend would add a second store. Gabriel keeps a native rebuildable
projection. Cognee has the same extraction and review concerns and is declined
for the same reason.

## Memory

Only analyst-approved memory is offered as context. Mem0 and Letta write or
edit memory without analyst review, so they are declined. Nocturne's rollback
idea is already covered by Gabriel's reviewed, forgettable memory. LangMem is
declined because Gabriel does not use LangGraph. GraphRAG is declined for case
memory because it is batch-oriented and LLM-extracted.

## OCSF

Validated `gabriel-source-events-v1` authentication failures project onto the
OCSF 1.10.0 authentication class. The projection is OCSF-aligned, not
OCSF-compliant. Mapping loss stays visible.

## Export adapters

Zeek, Suricata EVE, osquery and Velociraptor are import-only. Gabriel does not
run sensors, live queries, hunts or collection. Suricata is GPL-2.0 and
Velociraptor is AGPL-3.0; neither is bundled.
