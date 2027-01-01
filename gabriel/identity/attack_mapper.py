"""Map reported identifiers onto pinned ATT&CK vocabulary. A match is not proof."""
import re

from gabriel.identity.knowledge_base import attack_index

TECHNIQUE = re.compile(r'\bT[0-9]{4}(?:\.[0-9]{3})?\b')
MAX_TEXT = 8192
MAX_HITS = 32


def map_techniques(text, reported_ids=()):
    if type(text) is not str or len(text) > MAX_TEXT:
        raise ValueError('attack_map_input_invalid')
    index = attack_index()
    found = []
    seen = set()
    candidates = list(reported_ids) + TECHNIQUE.findall(text)
    lowered = text.lower()
    for ident in candidates:
        if ident in seen or ident not in index['techniques']:
            continue
        seen.add(ident)
        row = index['techniques'][ident]
        found.append(dict(id=ident, name=row['name'], domain=row['domain'],
                          version=row['version'], tactics=row['tactics'],
                          basis='identifier_vocabulary_match'))
        if len(found) >= MAX_HITS:
            break
    if len(found) < MAX_HITS:
        for ident, row in index['techniques'].items():
            name = row['name']
            if ident in seen or not name or len(name) < 8:
                continue
            if name.lower() in lowered:
                seen.add(ident)
                found.append(dict(id=ident, name=name, domain=row['domain'],
                                  version=row['version'], tactics=row['tactics'],
                                  basis='name_vocabulary_match'))
            if len(found) >= MAX_HITS:
                break
    return dict(
        matches=found,
        attack_versions=index['domains'],
        technique_occurred=False,
        attribution=False,
        label_is_vocabulary_match_not_proof=True,
        analyst_review_required=True,
    )
