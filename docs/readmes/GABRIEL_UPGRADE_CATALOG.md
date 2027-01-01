# Upgrade catalog decisions

This records adopt, pilot and watch items from the January 2027 research.
Avoid-tier projects are not implemented. The full coverage table is in
[`GABRIEL_UPGRADE_COVERAGE.md`](GABRIEL_UPGRADE_COVERAGE.md).

## Adopted or implemented as Gabriel-native capabilities

Sigma, ATT&CK, D3FEND, OCSF metadata, STIX reading, magic-byte identification,
PII screening, injection testing, Inspect-style qualification, triggers,
situation picture, export adapters and supplied-file helpers.

## Pilot items

| Project | Decision |
| --- | --- |
| Splunk security content | Narrative and ATT&CK mappings only; Splunk queries are not imported. |
| ThreatHunter-Playbook | Candidate text for local hunt playbooks after review; no automatic admission. |
| Anthropic Cybersecurity Skills | Defensive skill text may be rewritten to Gabriel's contract. Offensive skills are excluded. Skill text never grants tools. |
| MITRE ATLAS | Pinned vocabulary for injection reviews. |
| signature-base, capa, FLOSS, Chainsaw, Hayabusa, sigwood, Plaso, Mulder | See the forensic tool review. |
| LlamaFirewall | Not packaged; weights carry Llama terms. |
| Vigil SOC / Agentic Threat Hunting Framework | Patterns only. |
| Graphiti | Declined in favor of a native rebuildable projection. |
| promptfoo, garak, PyRIT, Snyk agent-scan | Offline Gabriel cases cover injection and unsafe clearance. Upstream offensive scan images are not wired into production paths. |

## Watch items

| Project | Decision |
| --- | --- |
| Attack Flow | Possible later export of analyst timelines; a flow is not evidence. |
| pySigma | LGPL; not needed while Gabriel validates a Sigma subset only. |
| OpenCTI / MISP | Offline export import only. MISP AGPL code is not embedded. Live lookups can leak indicators. |
| Timesketch, Volatility, Velociraptor, osquery, Zeek, Suricata | Import or decline as documented. |
| LangGraph | Declined. Replacing the coordinator would put consent and audit inside a general framework. |
| Nocturne, Mem0, Letta, Cognee, LangMem, GraphRAG | Declined or limited to reviewed-memory ideas. |
| CybersecurityBenchmarks | Extra cases can be added later after folder-license review. |
| NeMo Guardrails | Declined. Model-driven rails are weaker than Gabriel's symbolic gates. |

## Avoid

Playwright MCP, Browser Use, Stagehand, Skyvern, TRUDI, AiSOC, Honcho and
LLM Guard are not implemented. Upstream `mcp/`, `recon/` and `scanners/` stay
out of production defensive paths.
