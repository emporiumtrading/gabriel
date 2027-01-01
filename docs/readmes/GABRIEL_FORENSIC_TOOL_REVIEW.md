# Forensic tool license and isolation review

Phase 4 adds offline helpers over supplied bytes. Copyleft engines are not
bundled.

| Tool | License | Decision |
| --- | --- | --- |
| YARA / existing `scan_artifacts` | BSD-3-Clause | Eight reviewed behavioral rules. Matches stay hypotheses. |
| signature-base | DRL 1.1 | Not vendored. Gabriel ships its own reviewed behavioral rules instead of an unreviewed wholesale import. |
| capa | Apache-2.0 | Gabriel-native static capability labels only. capa is not packaged and samples are not executed. |
| FLOSS | Apache-2.0 | Static printable-string extraction only. Emulation is refused. |
| Chainsaw | GPL-3.0 | Not bundled. Separate-process distribution is not clean enough without a further license review, so Gabriel ships an adapter stub. |
| Hayabusa | RPL-1.5 | Not bundled. Same separate-process requirement; Chainsaw/Hayabusa remain optional future processes. |
| sigwood | MIT | Capability implemented as a local Zeek-export hunter. The small upstream project is not vendored. |
| Plaso | Apache-2.0 | Not bundled. Supplied-event timelines only. |
| Timesketch | Apache-2.0 | Declined. Overlaps Gabriel's own timeline and would add a service and database. |
| Volatility 3 | Volatility Software License | Not bundled. Gabriel only recognizes a supplied memory-image header. |
| Mulder | Apache-2.0 | Design reference only. No MCP tools admitted until a read-only audit. |

All helpers refuse execution of evidence, user-authored rules and network access.
