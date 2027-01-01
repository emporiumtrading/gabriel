"""Check what the control measured, separately from whether the exercise was authorized."""
from gabriel.identity.ownership import has
from . import consensus_boundary, evidence_referee


LESSONS = {
    "detection_engineering": "A legitimate exercise can expose a broken detector. Compare the actual grouping fields and thresholds with the required ones. Keep a control defect open even without incident impact.",
    "telemetry_health": "Compare the source sequence with the archive after delivery is due. A green heartbeat alone cannot establish completeness.",
    "identity_access": "Compare access times with the approved interval, including overnight shifts. Separate a later refused attempt from a successful use after expiry.",
    "malware_memory_exploit": "Compare transient executable code with independent clean runtime output and expected teardown. A filename alone proves little.",
}


def route(team, prediction, rows):
    lead, peer = consensus_boundary.route(team, prediction, rows)
    (_, event), (destination, proof) = rows
    if (lead == "incident_scoping" and peer == "telemetry_health"
            and has("archive|collector|warehouse|sink", destination)
            and has("recorded|sent|emitted", event)
            and has("sequence|range", proof) and has("jumps|skips|missing|gap", proof)):
        return peer, lead
    if (has("bulletin|intelligence|advisory|consortium", destination)
            and has("reported|observed|linked", proof) and has("same|matching", proof)
            and has("host|domain|infrastructure|indicator", proof)
            and lead != "threat_intelligence"):
        return "threat_intelligence", lead
    if (peer == "response_remediation" and lead == "exposure_vulnerability"
            and has("outage|lost access|disruption", event)
            and has("change|maintenance", destination)
            and has("cutover|rollback|failover|migration", proof)):
        return peer, lead
    return lead, peer


def resolve(role, rows, gaps, prediction, votes, finding, harm):
    result = consensus_boundary.resolve(role, rows, gaps, prediction, votes, finding, harm)
    if harm or gaps or result[0] not in ("abstain", "benign"):
        return result
    (source, event), (reference, proof) = rows
    text = event + " " + proof
    if (role == "detection_engineering" and result[0] == "benign"
            and has("different|separate|distinct|unrelated", event)
            and has("single|merged|grouped|combined|collapsed", event)
            and has("must|should|required|only", proof)
            and has("same|pair|per|within", proof)):
        return "abstain", "correlation_scope_mismatch"
    if (result != ("abstain", "open_question") or prediction[0] != "benign"
            or len(votes) != 2 or any(tuple(v) != ("benign", 1) for v in [*votes, finding])
            or source.strip().casefold() == reference.strip().casefold()
            or evidence_referee.MISUSE.search(text)
            or has(r"malicious|injected|stolen|tamper\w*|compromised|un\w*|except|but|"
                   r"also|other|additional|ignore|however|persist\w*|failed|not|loss|missing|"
                   r"mismatch\w*|modified|altered|different|attack\w*|harm\w*|suspicious", text)):
        return result
    if (role == "malware_memory_exploit" and has("executable", event)
            and has("clean", proof) and has("compiler|jit", proof)
            and has("bytes match|identical bytes", proof)
            and has("disappear|released|freed", proof) and has("closes|exits|shutdown", proof)):
        return "benign", "independent_runtime_match"
    return result
