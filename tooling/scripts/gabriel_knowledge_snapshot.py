#!/usr/bin/env python3
"""Build compact, hash-pinned knowledge snapshots from reviewed upstream files.

This script is an offline packaging step. Runtime Gabriel never downloads
knowledge. Inputs stay outside the repository; only the compact indexes and
license notices are committed.
"""
from hashlib import sha256
import json
from pathlib import Path
import re
import sys

SIGMA_RULES = (
    'windows/process_creation/proc_creation_win_powershell_base64_encoded_cmd.yml',
    'windows/process_creation/proc_creation_win_susp_shadow_copies_deletion.yml',
    'windows/process_creation/proc_creation_win_hktl_mimikatz_command_line.yml',
    'windows/process_creation/proc_creation_win_powershell_download_iex.yml',
    'windows/process_creation/proc_creation_win_powershell_invoke_webrequest_download.yml',
    'windows/powershell/powershell_script/posh_ps_susp_win32_shadowcopy_deletion.yml',
    'windows/file/file_event/file_event_win_hktl_mimikatz_files.yml',
    'linux/process_creation/proc_creation_lnx_cp_passwd_or_shadow_tmp.yml',
)


def digest(path):
    return sha256(Path(path).read_bytes()).hexdigest()


def write_json(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(value, indent=2, sort_keys=True) + '\n', encoding='utf-8')


def attack_id(obj):
    for ref in obj.get('external_references') or []:
        if ref.get('source_name') in {'mitre-attack', 'mitre-atlas'} and ref.get('external_id'):
            return ref['external_id']
    return None


def compact_attack(bundle, domain):
    collection = next(o for o in bundle['objects'] if o.get('type') == 'x-mitre-collection')
    tactics = []
    techniques = []
    for obj in bundle['objects']:
        if obj.get('revoked') or obj.get('x_mitre_deprecated'):
            continue
        if obj.get('type') == 'x-mitre-tactic':
            tactics.append(dict(
                id=attack_id(obj), name=obj.get('name'), shortname=obj.get('x_mitre_shortname')))
        elif obj.get('type') == 'attack-pattern':
            techniques.append(dict(
                id=attack_id(obj),
                name=obj.get('name'),
                subtechnique=bool(obj.get('x_mitre_is_subtechnique')),
                tactics=sorted({p.get('phase_name') for p in obj.get('kill_chain_phases') or [] if p.get('phase_name')}),
            ))
    techniques = [row for row in techniques if row['id']]
    tactics = [row for row in tactics if row['id']]
    return dict(
        domain=domain,
        version=collection.get('x_mitre_version'),
        modified=collection.get('modified'),
        source='mitre-attack/attack-stix-data',
        license='MITRE ATT&CK terms of use',
        tactics=sorted(tactics, key=lambda row: row['id']),
        techniques=sorted(techniques, key=lambda row: row['id']),
        technique_count=len(techniques),
        label_is_vocabulary_match_not_proof=True,
    )


def compact_d3fend(ontology, mappings):
    version = None
    techniques = {}
    for node in ontology['@graph']:
        if node.get('@type') == 'owl:Ontology' or (
                isinstance(node.get('@type'), list) and 'owl:Ontology' in node.get('@type')):
            version = node.get('owl:versionInfo')
        ident = node.get('d3f:d3fend-id')
        if ident:
            techniques[node.get('rdfs:label')] = dict(
                id=ident, name=node.get('rdfs:label'),
                definition=(node.get('d3f:definition') or '')[:400])
    mapped = {}
    for row in mappings['results']['bindings']:
        label = (row.get('def_tech_label') or {}).get('value')
        attack = (row.get('off_tech_id') or {}).get('value')
        tech = techniques.get(label)
        if not tech or not attack or not re.fullmatch(r'T[0-9]{4}(?:\.[0-9]{3})?', attack):
            continue
        mapped.setdefault(tech['id'], set()).add(attack)
    catalog = []
    for tech in sorted(techniques.values(), key=lambda row: row['id']):
        catalog.append(dict(tech, attack_techniques=sorted(mapped.get(tech['id'], ()))))
    return dict(
        version=version, source='d3fend/d3fend-ontology', license='MIT',
        techniques=catalog, technique_count=len(catalog),
        recommendation_only=True, deploys_controls=False,
    )


def compact_ocsf(root):
    categories = json.loads((root / 'categories.json').read_text())
    cat_uid = {name: spec['uid'] for name, spec in categories['attributes'].items()}
    classes = []
    for path in sorted((root / 'events').rglob('*.json')):
        doc = json.loads(path.read_text())
        if not isinstance(doc, dict) or 'uid' not in doc or 'name' not in doc:
            continue
        category = path.parent.name if path.parent != root / 'events' else doc.get('extends')
        uid = doc['uid']
        category_uid = cat_uid.get(category)
        class_uid = category_uid * 1000 + uid if isinstance(category_uid, int) and isinstance(uid, int) else None
        classes.append(dict(
            name=doc['name'], caption=doc.get('caption'), category=category,
            uid=uid, class_uid=class_uid, extends=doc.get('extends')))
    version = json.loads((root / 'version.json').read_text())['version']
    return dict(
        version=version, source='ocsf/ocsf-schema', license='Apache-2.0',
        classes=classes, class_count=len(classes),
        gabriel_schema='gabriel-source-events-v1',
        ocsf_compliant=False, mapping_loss_visible=True,
    )


def compact_atlas(bundle):
    collection = next(o for o in bundle['objects'] if o.get('type') == 'x-mitre-collection')
    techniques = []
    for obj in bundle['objects']:
        if obj.get('type') != 'attack-pattern' or obj.get('revoked') or obj.get('x_mitre_deprecated'):
            continue
        ident = attack_id(obj)
        if ident:
            techniques.append(dict(id=ident, name=obj.get('name')))
    return dict(
        version=collection.get('x_mitre_version') or '2026.12',
        source='mitre-atlas/atlas-data', license='Apache-2.0',
        techniques=sorted(techniques, key=lambda row: row['id']),
        technique_count=len(techniques),
    )


def compact_sigma(root, dest):
    dest.mkdir(parents=True, exist_ok=True)
    rules = []
    for relative in SIGMA_RULES:
        source = root / 'rules' / relative
        text = source.read_text(encoding='utf-8')
        target = dest / Path(relative).name
        target.write_text(text, encoding='utf-8')
        title = next((line[7:] for line in text.splitlines() if line.startswith('title: ')), target.stem)
        ident = next((line[4:] for line in text.splitlines() if line.startswith('id: ')), None)
        tags = [line[4:].strip() for line in text.splitlines() if line.startswith('    - attack.')]
        rules.append(dict(
            file=target.name, id=ident, title=title, tags=tags,
            sha256=sha256(text.encode()).hexdigest(), deployable=False, hypothesis_only=True))
    return dict(
        source='SigmaHQ/sigma', license='DRL-1.1', rules=rules, rule_count=len(rules),
        deploys_rules=False,
    )


def stix_subset(bundle, keep_ids):
    objects = []
    wanted = set(keep_ids)
    for obj in bundle['objects']:
        ident = attack_id(obj)
        if ident in wanted or obj.get('type') in {'x-mitre-collection', 'marking-definition', 'identity'}:
            objects.append({k: obj[k] for k in obj if k in {
                'type', 'id', 'spec_version', 'created', 'modified', 'name',
                'external_references', 'kill_chain_phases', 'x_mitre_version',
                'x_mitre_is_subtechnique', 'revoked', 'x_mitre_deprecated'}})
    return dict(type='bundle', id='bundle--gabriel-offline-attack-subset', objects=objects)


def main():
    if len(sys.argv) != 3:
        raise SystemExit('usage: gabriel_knowledge_snapshot.py INPUT_DIR OUTPUT_DIR')
    src, out = Path(sys.argv[1]), Path(sys.argv[2])
    out.mkdir(parents=True, exist_ok=True)
    enterprise = json.loads((src / 'enterprise-attack.json').read_text())
    write_json(out / 'attack_enterprise.json', compact_attack(enterprise, 'enterprise'))
    write_json(out / 'attack_ics.json', compact_attack(json.loads((src / 'ics-attack.json').read_text()), 'ics'))
    write_json(out / 'attack_mobile.json', compact_attack(json.loads((src / 'mobile-attack.json').read_text()), 'mobile'))
    write_json(out / 'd3fend.json', compact_d3fend(
        json.loads((src / 'd3fend.json').read_text()),
        json.loads((src / 'd3fend-full-mappings.json').read_text())))
    write_json(out / 'ocsf_classes.json', compact_ocsf(src / 'ocsf-1.10'))
    write_json(out / 'atlas.json', compact_atlas(json.loads((src / 'stix-atlas.json').read_text())))
    write_json(out / 'sigma_index.json', compact_sigma(src / 'sigma-src', out / 'sigma'))
    write_json(out / 'stix_attack_subset.json', stix_subset(enterprise, {'T1059.001', 'T1003.001', 'T1490', 'T1078'}))
    files = sorted(p for p in out.rglob('*') if p.is_file() and p.name != 'manifest.json')
    manifest = dict(
        schema_version=1,
        offline_only=True,
        downloads_at_runtime=False,
        files={str(p.relative_to(out)): dict(sha256=digest(p), bytes=p.stat().st_size) for p in files},
    )
    write_json(out / 'manifest.json', manifest)
    print(json.dumps(dict(files=len(files), manifest=digest(out / 'manifest.json')), sort_keys=True))


if __name__ == '__main__':
    main()
