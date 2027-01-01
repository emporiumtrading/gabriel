"""Identify supplied artifact types from magic bytes. Identification is not a verdict."""
import json

MAX_BYTES = 1048576

# Magika-style intake labels from fixed signatures. Optional Magika is not
# packaged: its ONNX runtime is not in the Alpine identity image, and a model
# download would break the offline install.
SIGNATURES = (
    (b'%PDF-', 'pdf'),
    (b'\x89PNG\r\n\x1a\n', 'png'),
    (b'\xff\xd8\xff', 'jpeg'),
    (b'PK\x03\x04', 'zip'),
    (b'\x1f\x8b', 'gzip'),
    (b'\x7fELF', 'elf'),
    (b'MZ', 'pe'),
    (b'\xd4\xc3\xb2\xa1', 'pcap'),
    (b'\xa1\xb2\xc3\xd4', 'pcap'),
    (b'\x0a\x0d\x0d\x0a', 'pcapng'),
    (b'EVF\x09\x0d\x0a\xff\x00', 'ewf'),
    (b'ElfFile\x00', 'evtx'),
)


def _text_kind(text):
    stripped = text.lstrip()
    try:
        json.loads(text)
        return 'json'
    except (json.JSONDecodeError, ValueError, RecursionError):
        pass
    lines = [line for line in text.splitlines() if line.strip()]
    if len(lines) >= 2:
        try:
            for line in lines:
                json.loads(line)
            return 'jsonl'
        except (json.JSONDecodeError, ValueError, RecursionError):
            pass
    if stripped.startswith('{') or stripped.startswith('['):
        return 'json'
    return 'text'


def identify(data, declared_kind=None):
    if not isinstance(data, (bytes, bytearray)) or not 1 <= len(data) <= MAX_BYTES:
        raise ValueError('artifact_size_limit')
    kind = 'unknown'
    for magic, label in SIGNATURES:
        if data.startswith(magic):
            kind = label
            break
    else:
        try:
            text = bytes(data).decode('utf-8')
        except UnicodeError:
            kind = 'binary'
        else:
            kind = _text_kind(text)
    mismatch = bool(declared_kind) and declared_kind not in {kind, 'file'}
    if declared_kind == 'pcap' and kind in {'pcap', 'pcapng'}:
        mismatch = False
    return dict(
        identified_type=kind,
        declared_kind=declared_kind,
        type_mismatch=mismatch,
        engine='gabriel-magic-identify-v1',
        reference_engine='google/magika',
        executes_content=False,
        maliciousness='unqualified',
    )
