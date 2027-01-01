"""Recommend D3FEND countermeasures for ATT&CK identifiers. Never deploy them."""
from gabriel.identity.knowledge_base import d3fend_index

MAX_TECHNIQUES = 16
MAX_RECOMMENDATIONS = 24


def recommend(attack_ids):
    if (type(attack_ids) not in {list, tuple} or not 1 <= len(attack_ids) <= MAX_TECHNIQUES
            or any(type(item) is not str for item in attack_ids)):
        raise ValueError('d3fend_input_invalid')
    index = d3fend_index()
    wanted = set(attack_ids)
    recommendations = []
    for tech in index['techniques']:
        overlap = sorted(wanted.intersection(tech.get('attack_techniques') or ()))
        if not overlap:
            continue
        recommendations.append(dict(
            id=tech['id'], name=tech['name'], counters=overlap,
            definition=tech.get('definition') or '',
            recommendation_only=True, deployed=False,
        ))
        if len(recommendations) >= MAX_RECOMMENDATIONS:
            break
    return dict(
        d3fend_version=index['version'],
        recommendations=recommendations,
        deploys_controls=False,
        effectiveness_proven=False,
        analyst_review_required=True,
    )
