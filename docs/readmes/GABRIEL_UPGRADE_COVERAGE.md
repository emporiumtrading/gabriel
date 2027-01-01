# Upgrade research coverage

This table covers every adopt-now, pilot and watch project in the January 2027
upgrade research. Avoid-tier projects stay unimplemented.

Status values:

- **Shipped**: a Gabriel-native capability is in the stacked upgrade PRs.
- **Separate process after license review**: the upstream engine is not bundled.
- **Declined or deferred**: not implemented, with the concrete reason.

| Project | Tier | Status | Where | Reason |
| --- | --- | --- | --- | --- |
| Sigma rules | Adopt now | Shipped | #228 `gabriel/knowledge/`, `gabriel/identity/knowledge_base.py` | Reviewed SigmaHQ subset is pinned. Rules stay hypotheses and are not deployed. |
| MITRE ATT&CK STIX data | Adopt now | Shipped | #228 `gabriel/identity/attack_mapper.py` | Pinned ATT&CK 20.2 vocabulary match. A label is not proof the technique occurred. |
| MITRE D3FEND ontology | Adopt now | Shipped | #228 `gabriel/identity/d3fend_mapper.py` | Recommendations only. Gabriel does not deploy controls. |
| OCSF schema | Adopt now | Shipped | #231 `gabriel/identity/ocsf_normalize.py` | OCSF 1.10.0 projection. Mapping loss stays visible. Not claimed as OCSF-compliant. |
| stix2 Python library | Adopt now | Shipped | #228 `gabriel/identity/stix_reader.py` | Offline pinned STIX reader. The stix2 package is not required at runtime. |
| Magika | Adopt now | Shipped | #228 `gabriel/identity/file_identify.py` | Magic-byte identification. Magika/ONNX is not packaged because the identity image has no model runtime. |
| YARA | Adopt now | Shipped | #232 and phase 6 `gabriel/toolbox/engine.py` | Existing `scan_artifacts` now evaluates eight reviewed behavioral rules. Matches stay hypotheses. |
| Presidio | Adopt now | Shipped | #228 `gabriel/identity/content_screen.py` | Best-effort PII redaction. Presidio models are not downloaded. The fail-closed secret filter stays last. |
| Inspect AI | Adopt now | Shipped | #228 `gabriel/identity/qualification_harness.py` | Offline generated qualification cases. Inspect AI is a design reference, not a packaged dependency. |
| AgentDojo | Adopt now | Shipped | #228 and phase 6 `gabriel/identity/injection_suite.py` | Gabriel-specific injection cases in console page text. AgentDojo itself is not vendored. |
| Splunk security content | Pilot | Shipped | #232 `gabriel/identity/knowledge_candidates.py` | Narrative and ATT&CK mappings only. Splunk queries are not imported. |
| ThreatHunter-Playbook | Pilot | Shipped | #232 `gabriel/identity/knowledge_candidates.py` | Candidate hunt records. No automatic admission. |
| Anthropic Cybersecurity Skills | Pilot | Shipped | #232 `gabriel/identity/knowledge_candidates.py` | One rewritten defensive skill candidate. Offensive skills are excluded. Skill text never grants tools. |
| MITRE ATLAS data | Pilot | Shipped | #228 `gabriel/knowledge/` | Pinned ATLAS vocabulary for injection reviews. |
| signature-base | Pilot | Declined or deferred | phase 6 `docs/readmes/GABRIEL_FORENSIC_TOOL_REVIEW.md` | Wholesale DRL import was not rule-reviewed. Gabriel ships its own reviewed behavioral rules instead. |
| capa | Pilot | Shipped | phase 6 `gabriel/identity/forensic_tools.py` | Bounded static capability labels. capa is not packaged and samples are not executed. |
| FLOSS | Pilot | Shipped | #232 `gabriel/identity/forensic_tools.py` | Static printable-string extraction only. Emulation is refused. |
| Chainsaw | Pilot | Separate process after license review | #232 `docs/readmes/GABRIEL_FORENSIC_TOOL_REVIEW.md` | GPL-3.0. Not bundled. A separate pinned process needs a further license review before distribution. |
| Hayabusa | Pilot | Separate process after license review | #232 `docs/readmes/GABRIEL_FORENSIC_TOOL_REVIEW.md` | RPL-1.5 copyleft. Not bundled. Same separate-process requirement as Chainsaw. |
| sigwood | Pilot | Shipped | #232 `gabriel/identity/forensic_tools.py` | Local Zeek-export hunter. The small upstream project is not vendored. |
| Plaso | Pilot | Declined or deferred | #232 `gabriel/identity/forensic_tools.py` | Large parser surface. Gabriel builds timelines only from supplied events. |
| Mulder | Pilot | Declined or deferred | #232 `gabriel/identity/knowledge_candidates.py` | Design reference only. No Mulder MCP tools are admitted until a read-only audit. |
| LlamaFirewall | Pilot | Declined or deferred | #228 `gabriel/identity/injection_detect.py` | Prompt Guard weights carry Llama terms. Gabriel uses a deterministic detector that never grants tools. |
| Vigil SOC | Pilot | Shipped | #230 `docs/readmes/GABRIEL_SELF_STARTING_TRIGGERS.md` | Lower-only autonomy pattern. Vigil response agents are not adopted. |
| Agentic Threat Hunting Framework | Pilot | Shipped | #232 `gabriel/identity/knowledge_candidates.py` | Learn, Observe, Check, Keep record shape only. External research agents are not called. |
| Graphiti | Pilot | Declined or deferred | #231 `gabriel/identity/situation_picture.py` | LLM extraction can invent facts. Gabriel uses a native rebuildable case projection. |
| promptfoo | Pilot | Shipped | phase 6 `gabriel/identity/injection_suite.py` | Offline Gabriel regression cases. promptfoo is not packaged, and its fetchable datasets stay unused. |
| garak | Pilot | Shipped | phase 6 `gabriel/identity/injection_suite.py` | Gabriel-specific injection and leakage cases. The upstream scanner image is not wired into production. |
| PyRIT | Pilot | Shipped | phase 6 `gabriel/identity/injection_suite.py` | Offline cases only. PyRIT is not run against external models. |
| Snyk agent-scan | Pilot | Shipped | #232 `gabriel/identity/knowledge_candidates.py` | Offline manifest admission. Runtime network inspection is not used. |
| Attack Flow | Watch | Shipped | #232 `gabriel/identity/knowledge_candidates.py` | Analyst narrative export. A flow is not evidence. |
| pySigma | Watch | Declined or deferred | #228 `docs/readmes/GABRIEL_UPGRADE_CATALOG.md` | LGPL, and not needed while Gabriel validates a Sigma subset only. |
| OpenCTI | Watch | Shipped | phase 6 `gabriel/identity/export_adapters.py` | Offline export import only. Live lookups are refused. |
| MISP | Watch | Shipped | phase 6 `gabriel/identity/export_adapters.py` | Offline export import only. AGPL code is not embedded. |
| Timesketch | Watch | Declined or deferred | #232 `docs/readmes/GABRIEL_FORENSIC_TOOL_REVIEW.md` | Overlaps Gabriel's own timeline and would add a service and database. |
| Volatility 3 | Watch | Declined or deferred | phase 6 `gabriel/identity/forensic_tools.py` | License requires sharing distributed additions. Gabriel only recognizes a supplied memory-image header. |
| Velociraptor | Watch | Shipped | #231 `gabriel/identity/export_adapters.py` | Exported collections only. Hunts and collection are never triggered. |
| osquery | Watch | Shipped | #231 `gabriel/identity/export_adapters.py` | Imported results of an approved query pack only. |
| Zeek | Watch | Shipped | #231 `gabriel/identity/export_adapters.py` | Exported conn logs only. The sensor is not run. |
| Suricata | Watch | Shipped | #231 `gabriel/identity/export_adapters.py` | Exported EVE alerts only. GPL-2.0 engine is not bundled. |
| LangGraph | Watch | Declined or deferred | #230 `docs/readmes/GABRIEL_UPGRADE_CATALOG.md` | Replacing the coordinator would put consent and audit inside a general framework. |
| Nocturne Memory | Watch | Declined or deferred | #231 `docs/readmes/GABRIEL_SITUATION_PICTURE.md` | Gabriel already has reviewed, forgettable memory. |
| Mem0 | Watch | Shipped | phase 6 `gabriel/identity/knowledge_candidates.py` | Automatic extraction is refused. A candidate can only become a proposal after analyst review. |
| Letta | Watch | Shipped | phase 6 `gabriel/identity/knowledge_candidates.py` | Self-editing memory is refused by the same review gate. |
| Cognee | Watch | Declined or deferred | #231 `docs/readmes/GABRIEL_SITUATION_PICTURE.md` | Same LLM-extraction and review concerns as Graphiti. |
| LangMem | Watch | Declined or deferred | #231 `docs/readmes/GABRIEL_SITUATION_PICTURE.md` | Ties memory to LangGraph, which Gabriel does not use. |
| GraphRAG | Watch | Declined or deferred | #231 `docs/readmes/GABRIEL_SITUATION_PICTURE.md` | Batch LLM extraction is too heavy for case memory. |
| CybersecurityBenchmarks | Watch | Declined or deferred | phase 6 `docs/readmes/GABRIEL_UPGRADE_COVERAGE.md` | Folder license sits inside a Llama-licensed repo. Gabriel added its own cases instead of copying that suite. |
| NeMo Guardrails | Watch | Declined or deferred | #228 `docs/readmes/GABRIEL_UPGRADE_CATALOG.md` | Model-driven rails are weaker than Gabriel's existing symbolic gates. |
