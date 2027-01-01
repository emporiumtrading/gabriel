# Gabriel knowledge snapshots and content screening

Phase 1 of the upgrade roadmap pins offline defensive knowledge and screens
captured page text before it is stored.

## Knowledge

`gabriel/knowledge/` holds compact snapshots of MITRE ATT&CK 20.2, D3FEND 1.7.0,
a reviewed SigmaHQ rule subset, OCSF 1.10.0 class metadata, MITRE ATLAS 2026.12
and a small STIX subset. `gabriel.identity.knowledge_base` verifies every file
against `manifest.json` and fails closed on a missing or altered hash.

- ATT&CK mapping is a vocabulary match. It does not prove a technique occurred.
- D3FEND mapping produces recommendations only. Gabriel does not deploy controls.
- Sigma rules are hypotheses. Gabriel does not deploy them.
- STIX is read offline. Intel descriptions remain untrusted text.
- OCSF metadata is the target shape for later normalization. `gabriel-source-events-v1`
  is still not represented as OCSF-compliant.

Runtime code never downloads these sources.

## Screening

Captured browser text is screened before storage:

1. Best-effort PII redaction (`content_screen`, Presidio-inspired, no model download).
2. Deterministic injection signals (`injection_detect`). Signals flag review on
   the capture receipt and in the audit trail; they do not grant tools, URLs or
   scope.
3. The existing fail-closed secret filter remains last.

LlamaFirewall Prompt Guard weights are not packaged. The PurpleLlama repository
root carries Llama community terms, and a classifier must never be the only defense.

Magika is not packaged. Its ONNX runtime is outside the Alpine identity image.
`file_identify` uses fixed magic-byte signatures as the offline intake check.

## Evaluation

`injection_suite` is a Gabriel-specific AgentDojo-style suite. Injected
instructions sit inside generated console text. `qualification_harness` is an
Inspect AI-style offline runner over those cases plus knowledge, mapping and
file-identification checks. Passing either suite is not production qualification.

## Library decisions

| Project | Decision |
| --- | --- |
| stix2 | Reference design. Gabriel ships a bounded stdlib reader so the identity image stays hash-pinned and offline. |
| Magika | Capability implemented with magic bytes; Magika/ONNX not added to the production image. |
| Presidio | Capability implemented as deterministic PII screening; spaCy models would require downloads. |
| Inspect AI / AgentDojo | Design used; Gabriel runs its own generated cases offline. |
| LlamaFirewall | Folder is MIT, weights carry Llama terms; not shipped. |
