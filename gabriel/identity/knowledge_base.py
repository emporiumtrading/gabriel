"""Load hash-pinned offline knowledge. Never fetch, deploy or treat labels as proof."""
from functools import lru_cache
from hashlib import sha256
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'knowledge'
MANIFEST = ROOT / 'manifest.json'


class KnowledgeError(ValueError):
    """Pinned knowledge is missing, altered or outside the reviewed snapshot."""


def _digest(path):
    return sha256(path.read_bytes()).hexdigest()


@lru_cache(maxsize=1)
def manifest():
    if not MANIFEST.is_file():
        raise KnowledgeError('knowledge_manifest_missing')
    doc = json.loads(MANIFEST.read_text(encoding='utf-8'))
    if (type(doc) is not dict or doc.get('schema_version') != 1
            or doc.get('offline_only') is not True or doc.get('downloads_at_runtime') is not False
            or type(doc.get('files')) is not dict or not doc['files']):
        raise KnowledgeError('knowledge_manifest_invalid')
    for relative, meta in doc['files'].items():
        path = (ROOT / relative).resolve()
        if ROOT.resolve() not in path.parents or not path.is_file():
            raise KnowledgeError('knowledge_file_missing')
        if (type(meta) is not dict or meta.get('sha256') != _digest(path)
                or meta.get('bytes') != path.stat().st_size):
            raise KnowledgeError('knowledge_hash_mismatch')
    return doc


def load(name):
    manifest()
    path = ROOT / name
    if name not in manifest()['files']:
        raise KnowledgeError('knowledge_file_unlisted')
    if path.suffix == '.json':
        return json.loads(path.read_text(encoding='utf-8'))
    return path.read_text(encoding='utf-8')


@lru_cache(maxsize=1)
def attack_index():
    domains = [load(name) for name in ('attack_enterprise.json', 'attack_ics.json', 'attack_mobile.json')]
    techniques = {}
    for domain in domains:
        for row in domain['techniques']:
            techniques[row['id']] = dict(row, domain=domain['domain'], version=domain['version'])
    return dict(domains=[{k: d[k] for k in ('domain', 'version', 'technique_count')} for d in domains],
                techniques=techniques, label_is_vocabulary_match_not_proof=True)


@lru_cache(maxsize=1)
def d3fend_index():
    return load('d3fend.json')


@lru_cache(maxsize=1)
def ocsf_index():
    return load('ocsf_classes.json')


@lru_cache(maxsize=1)
def atlas_index():
    return load('atlas.json')


@lru_cache(maxsize=1)
def sigma_index():
    return load('sigma_index.json')


def readiness():
    doc = manifest()
    attack = attack_index()
    return dict(
        status='ready',
        files=len(doc['files']),
        attack_version=attack['domains'][0]['version'],
        attack_techniques=len(attack['techniques']),
        d3fend_version=d3fend_index()['version'],
        ocsf_version=ocsf_index()['version'],
        atlas_techniques=atlas_index()['technique_count'],
        sigma_rules=sigma_index()['rule_count'],
        downloads_at_runtime=False,
        labels_are_proof=False,
    )
