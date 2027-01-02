"""Read pinned offline STIX 2 bundles. Descriptions remain untrusted text."""
import json
import re

from gabriel.identity.knowledge_base import KnowledgeError, load

ALLOWED_TYPES = frozenset({
    'bundle', 'attack-pattern', 'x-mitre-tactic', 'x-mitre-collection',
    'course-of-action', 'marking-definition', 'identity', 'relationship',
})
ID = re.compile(r'[a-z0-9-]+--[0-9a-f-]{36}\Z')
MAX_OBJECTS = 4096


def parse_bundle(raw):
    if isinstance(raw, (bytes, bytearray)):
        raw = raw.decode('utf-8')
    if isinstance(raw, str):
        doc = json.loads(raw)
    elif isinstance(raw, dict):
        doc = raw
    else:
        raise KnowledgeError('stix_bundle_invalid')
    if (type(doc) is not dict or doc.get('type') != 'bundle'
            or type(doc.get('objects')) is not list or not 1 <= len(doc['objects']) <= MAX_OBJECTS):
        raise KnowledgeError('stix_bundle_invalid')
    objects = []
    for obj in doc['objects']:
        if (type(obj) is not dict or obj.get('type') not in ALLOWED_TYPES
                or not isinstance(obj.get('id'), str) or not ID.fullmatch(obj['id'])):
            raise KnowledgeError('stix_object_rejected')
        objects.append(dict(
            type=obj['type'], id=obj['id'], name=obj.get('name'),
            external_ids=[ref.get('external_id') for ref in obj.get('external_references') or []
                          if isinstance(ref, dict) and ref.get('external_id')],
            untrusted_text=True,
        ))
    return dict(
        object_count=len(objects), objects=objects, offline=True,
        contacted_server=False, intel_descriptions_trusted=False,
        library='gabriel-stix-reader-v1', reference_library='oasis-open/cti-python-stix2',
    )


def load_pinned_attack_subset():
    return parse_bundle(load('stix_attack_subset.json'))
