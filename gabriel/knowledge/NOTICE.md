# Pinned defensive knowledge

These files are compact, reviewed snapshots for offline Gabriel use. Runtime
code never downloads replacements. A technique or rule label is a vocabulary
match or hypothesis, never proof that an attack occurred and never authority
to deploy a control.

| Snapshot | Upstream | Version | License |
| --- | --- | --- | --- |
| `attack_*.json`, `stix_attack_subset.json` | MITRE ATT&CK STIX data | 20.2 | MITRE ATT&CK Terms of Use |
| `d3fend.json` | MITRE D3FEND ontology and inferred mappings | 1.7.0 | MIT |
| `sigma/` and `sigma_index.json` | SigmaHQ reviewed rule subset | pinned files | Detection Rule License 1.1 |
| `ocsf_classes.json` | OCSF schema | 1.10.0 | Apache-2.0 |
| `atlas.json` | MITRE ATLAS | 2026.12 | Apache-2.0 |

Rebuild only with `tooling/scripts/gabriel_knowledge_snapshot.py` against the
same upstream inputs, then review the new hashes in `manifest.json`.
