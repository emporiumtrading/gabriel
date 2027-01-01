"""Use generated facts to check local catalog results and their queue projection."""
from hashlib import sha256
import json
from uuid import uuid4

from gabriel.identity import catalog_intel_hunt as catalog
from gabriel.identity import hermes_dispatch as routing


def probe(name, expired, verified):
    case, evidence, entity = (str(uuid4()) for _ in range(3))
    when = "2026-03-11T04:00:00Z"
    until = "2026-03-11T05:00:00Z" if expired else "2026-03-11T09:00:00Z"
    if name in catalog.HUNT_SKILLS:
        kind = "hunt_observation"
        data = dict(observation_id=str(uuid4()), behavior=catalog.HUNT_SKILLS[name],
                    signal="execution", state="observed", baseline="unexpected",
                    authorized="unknown", correlation_id=str(uuid4()), valid_until=until)
        expected = "stale_observation" if expired else "reported_activity_authority_unknown"
    else:
        kind = "intelligence_assertion"
        data = dict(assessment_id=str(uuid4()), topic=catalog.INTELLIGENCE_SKILLS[name],
                    assertion="observed", source_class="official", confidence="medium",
                    effective_at=when, authorized="no", valid_until=until)
        expected = "expired_assertion" if expired else "unauthorized_source_assertion"
    digest = sha256(json.dumps(data, sort_keys=True).encode()).hexdigest()
    fact = dict(id=str(uuid4()), type=kind, evidence_id=evidence, entity_id=entity,
                evidence_digest=digest, event_time=when, data=data)
    doc = dict(version="specialist-facts-v1", case_id=case, facts=[fact], as_of="2026-03-11T06:00:00Z")
    # Simulated local receipts only. This probe has no Workbench connection.
    refs = [dict(kind="case_record", ref="case/"+case, record_id=case),
            dict(kind="evidence_metadata", ref="evidence/"+evidence, record_id=evidence,
                 digest=digest, content_integrity="verified")]
    result = catalog.evaluate(name, doc, verified_refs=refs if verified else ())
    assert result["status_counts"] == {expected if verified else "source_integrity_unverified": 1}
    metric = expected + "_count" if verified else "verification_incomplete"
    check = dict(name=name, executed=True, evidence=[evidence], metrics=routing.routing_metrics(result))
    report = dict(roles={catalog.SKILLS[name]: dict(additional_skills=[check])})
    packet = dict(last=[], prior=[], conflict=False, gaps=[])
    routing.bind_checks(packet, routing.cited_checks(report, evidence), report, evidence)
    assert routing.validated(packet)["check_signals"] == {name: [metric]}
    assert not any(value in json.dumps(packet) for value in (case, evidence, entity, digest))
    assert not routing.cited_checks(report, str(uuid4()))


if __name__ == "__main__":
    for skill in catalog.SKILLS:
        for expired in (True, False):
            for verified in (True, False):
                probe(skill, expired, verified)
    print(len(catalog.SKILLS), "skills passed all four freshness and source verification combinations")
