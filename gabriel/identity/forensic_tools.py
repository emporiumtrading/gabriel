"""Offline forensic helpers over supplied bytes. Never execute samples or fetch rules."""
from collections import Counter
from datetime import datetime
import json
import re

from gabriel.identity.file_identify import identify

MAX_BYTES = 1048576
PRINTABLE = re.compile(rb'[\x20-\x7e]{6,}')


def inspect_supplied_file(data, declared_kind=None):
    identified = identify(data, declared_kind)
    strings = [item.decode('ascii')[:80] for item in PRINTABLE.findall(bytes(data)[:65536])][:32]
    blob = bytes(data)
    evtx = blob.startswith(b'ElfFile\x00')
    memory = blob.startswith(b'PAGEDU64') or blob.startswith(b'MDMP')
    capabilities = static_capabilities(blob)
    return dict(
        identified_type=identified['identified_type'],
        type_mismatch=identified['type_mismatch'],
        evtx_header=evtx,
        memory_image_header=memory,
        static_capabilities=capabilities,
        static_strings=strings,
        strings_are_hypotheses=True,
        executed_sample=False,
        floss_emulation=False,
        capa_bundled=False,
        chainsaw_bundled=False,
        hayabusa_bundled=False,
        volatility_bundled=False,
        plaso_bundled=False,
    )


CAPABILITY_MARKERS = (
    ('process_injection_reference', (b'createremotethread', b'virtualallocex')),
    ('download_reference', (b'urldownloadtofile', b'winhttpopen')),
    ('persistence_reference', (b'currentversion\\run', b'schtasks')),
)


def static_capabilities(data):
    """Label static capability hints. This is not capa and never executes the sample."""
    blob = bytes(data)[:65536].lower()
    found = []
    for name, markers in CAPABILITY_MARKERS:
        if any(marker in blob for marker in markers):
            found.append(name)
    return dict(
        engine='gabriel-capa-style-v1',
        reference='mandiant/capa',
        capabilities=found,
        capa_bundled=False,
        executed_sample=False,
        hypotheses_only=True,
    )


def hunt_zeek_export(raw):
    if isinstance(raw, str):
        raw = raw.encode('utf-8')
    if not isinstance(raw, (bytes, bytearray)) or not 1 <= len(raw) <= MAX_BYTES:
        raise ValueError('zeek_hunt_limit')
    lines = []
    for line in bytes(raw).decode('utf-8').splitlines():
        if not line or line.startswith('#'):
            continue
        if len(lines) >= 500:
            raise ValueError('zeek_hunt_limit')
        lines.append(json.loads(line))
    if not lines:
        raise ValueError('zeek_hunt_limit')
    dns = Counter()
    rare = Counter()
    for row in lines:
        if type(row) is not dict:
            raise ValueError('zeek_hunt_schema')
        query = row.get('query')
        if isinstance(query, str):
            dns[query] += 1
        service = row.get('service') or row.get('proto') or 'unknown'
        rare[str(service)] += 1
    beacon_candidates = [name for name, count in dns.items() if count >= 5]
    rare_services = [name for name, count in rare.items() if count == 1]
    return dict(
        engine='gabriel-sigwood-style-v1',
        reference='helixmap/sigwood',
        records=len(lines),
        beacon_candidates=beacon_candidates[:16],
        rare_services=rare_services[:16],
        live_sensor=False,
        hypotheses_only=True,
    )


def supplied_timeline(events):
    if type(events) is not list or not 1 <= len(events) <= 256:
        raise ValueError('timeline_limit')
    parsed = []
    for row in events:
        if type(row) is not dict or set(row) != {'timestamp', 'summary'}:
            raise ValueError('timeline_schema')
        instant = datetime.fromisoformat(row['timestamp'].replace('Z', '+00:00'))
        if instant.utcoffset() is None:
            raise ValueError('timeline_timezone_required')
        parsed.append((instant, str(row['summary'])[:160]))
    parsed.sort(key=lambda item: item[0])
    return dict(
        engine='gabriel-supplied-timeline-v1',
        events=len(parsed),
        first=parsed[0][0].isoformat(),
        last=parsed[-1][0].isoformat(),
        clocks_verified=False,
        plaso_used=False,
        timesketch_used=False,
    )
