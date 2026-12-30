"""Strict, bounded parsers for small forensic exports.

The parsers inspect supplied bytes only.  They do not execute content, extract
archives, follow links, open databases, or attempt to interpret complex binary
forensic formats.
"""

from __future__ import annotations

from datetime import datetime, timezone
from email import policy
from email.parser import BytesHeaderParser
from hashlib import sha256
from ipaddress import ip_address
from io import BytesIO
import json
import math
import re
from xml.etree import ElementTree
from zipfile import BadZipFile, ZipFile


MAX_TEXT_BYTES = 1_048_576
MAX_HEADER_BYTES = 65_536
MAX_ARCHIVE_BYTES = 8_388_608
MAX_RECORDS = 256
MAX_FIELD_CHARS = 4_096
MAX_ARCHIVE_EXPANDED_BYTES = 1_073_741_824
COMPLEX_BINARY_KINDS = frozenset({
    "amcache", "disk_image", "memory_dump", "malware_binary", "prefetch",
    "shimcache", "container_layer",
})


class ArtifactParseError(ValueError):
    """Raised when supplied bytes cannot be inspected within the safe subset."""


def _bytes(payload: bytes, limit: int) -> bytes:
    if type(payload) is not bytes or not payload or len(payload) > limit:
        raise ArtifactParseError("invalid_or_oversized_artifact")
    return payload


def _text(payload: bytes, *, encodings=("utf-8",), limit=MAX_TEXT_BYTES) -> str:
    raw = _bytes(payload, limit)
    for encoding in encodings:
        try:
            value = raw.decode(encoding, errors="strict")
        except UnicodeDecodeError:
            continue
        if "\x00" in value:
            raise ArtifactParseError("embedded_nul")
        return value
    raise ArtifactParseError("unsupported_text_encoding")


def _field(value) -> str:
    text = str(value)
    if len(text) > MAX_FIELD_CHARS or any(ord(char) < 32 and char not in "\t\n\r" for char in text):
        raise ArtifactParseError("invalid_field_value")
    return text


def _strict_text(value) -> str:
    if type(value) is not str or not value:
        raise ArtifactParseError("invalid_text_field")
    return _field(value)


def parse_json_lines(payload: bytes) -> list[dict]:
    rows = []
    for line in _text(payload).splitlines():
        if not line.strip():
            continue
        if len(rows) >= MAX_RECORDS:
            raise ArtifactParseError("record_limit_exceeded")
        try:
            row = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as error:
            raise ArtifactParseError("invalid_json_line") from error
        if type(row) is not dict or len(row) > 64:
            raise ArtifactParseError("invalid_json_record")
        normalized = {}
        for key, value in row.items():
            if type(key) is not str or type(value) not in {str, int, float, bool, type(None)}:
                raise ArtifactParseError("unsupported_json_value")
            normalized[_field(key)] = value if value is None or type(value) is not str else _field(value)
        rows.append(normalized)
    return rows


def parse_windows_event_xml(payload: bytes) -> list[dict]:
    raw = _bytes(payload, MAX_TEXT_BYTES)
    upper = raw.upper()
    if b"<!DOCTYPE" in upper or b"<!ENTITY" in upper:
        raise ArtifactParseError("xml_entities_not_allowed")
    try:
        root = ElementTree.fromstring(raw)
    except ElementTree.ParseError as error:
        raise ArtifactParseError("invalid_event_xml") from error
    events = [root] if root.tag.rsplit("}", 1)[-1] == "Event" else [
        node for node in root.iter() if node.tag.rsplit("}", 1)[-1] == "Event"
    ]
    if not events or len(events) > MAX_RECORDS:
        raise ArtifactParseError("invalid_event_count")
    rows = []
    for event in events:
        row = {"event_id": None, "provider": None, "computer": None,
               "system_time": None, "data": {}}
        for node in event.iter():
            tag = node.tag.rsplit("}", 1)[-1]
            if tag == "EventID" and node.text is not None:
                row["event_id"] = _field(node.text.strip())
            elif tag == "Provider":
                row["provider"] = _field(node.attrib.get("Name", ""))
            elif tag == "Computer" and node.text is not None:
                row["computer"] = _field(node.text.strip())
            elif tag == "TimeCreated":
                row["system_time"] = _field(node.attrib.get("SystemTime", ""))
            elif tag == "Data" and node.text is not None and len(row["data"]) < 64:
                key = _field(node.attrib.get("Name", str(len(row["data"]))))
                row["data"][key] = _field(node.text.strip())
        rows.append(row)
    return rows


def parse_email_headers(payload: bytes) -> list[dict]:
    raw = _bytes(payload, MAX_HEADER_BYTES)
    boundary = raw.find(b"\r\n\r\n")
    if boundary < 0:
        boundary = raw.find(b"\n\n")
    header_bytes = raw if boundary < 0 else raw[:boundary]
    try:
        message = BytesHeaderParser(policy=policy.default).parsebytes(header_bytes + b"\r\n\r\n")
    except (ValueError, UnicodeError) as error:
        raise ArtifactParseError("invalid_email_headers") from error
    if message.defects or len(message.keys()) > 128:
        raise ArtifactParseError("invalid_email_headers")
    return [{"name": _field(name.lower()), "value": _field(str(value))}
            for name, value in message.raw_items()]


def parse_zip_metadata(payload: bytes) -> list[dict]:
    raw = _bytes(payload, MAX_ARCHIVE_BYTES)
    try:
        with ZipFile(BytesIO(raw)) as archive:
            infos = archive.infolist()
    except (BadZipFile, OSError, ValueError) as error:
        raise ArtifactParseError("invalid_zip_archive") from error
    if len(infos) > MAX_RECORDS or sum(info.file_size for info in infos) > MAX_ARCHIVE_EXPANDED_BYTES:
        raise ArtifactParseError("archive_limit_exceeded")
    return [{
        "name": _field(info.filename),
        "compressed_size": info.compress_size,
        "uncompressed_size": info.file_size,
        "crc32": f"{info.CRC:08x}",
        "encrypted": bool(info.flag_bits & 1),
        "unsafe_path": info.filename.startswith(("/", "\\")) or ".." in re.split(r"[/\\]+", info.filename),
    } for info in infos]


def parse_registry_export(payload: bytes) -> list[dict]:
    text = _text(payload, encodings=("utf-16", "utf-8-sig", "utf-8"))
    lines = text.splitlines()
    if not lines or lines[0].strip() != "Windows Registry Editor Version 5.00":
        raise ArtifactParseError("invalid_registry_export")
    current = None
    rows = []
    for raw in lines[1:]:
        line = raw.strip()
        if not line or line.startswith(";"):
            continue
        if line.startswith("[") and line.endswith("]"):
            current = _field(line[1:-1])
            continue
        if current is None or "=" not in line or len(rows) >= MAX_RECORDS:
            raise ArtifactParseError("invalid_registry_record")
        name, value = line.split("=", 1)
        rows.append({"key": current, "name": _field(name), "value": _field(value)})
    return rows


def parse_powershell_history(payload: bytes) -> list[dict]:
    lines = _text(payload).splitlines()
    if len(lines) > MAX_RECORDS:
        raise ArtifactParseError("record_limit_exceeded")
    rows = []
    for number, line in enumerate(lines, 1):
        if not line.strip():
            continue
        encoded = _field(line).encode("utf-8")
        rows.append({"line": number, "command_digest": sha256(encoded).hexdigest(), "byte_length": len(encoded)})
    return rows


DEFENSIVE_IMPORT_VERSION = "gabriel-defensive-import-v1"
PASSIVE_BOUNDARY = {
    "passive_import": True,
    "source_authenticated": False,
    "source_clock_verified": False,
    "detection_qualified": False,
    "external_actions_authorized": False,
}


def _json_objects(payload: bytes) -> tuple[str, list[tuple[int, dict]]]:
    raw = _text(payload)
    rows = []
    for line_number, line in enumerate(raw.splitlines(), 1):
        if not line.strip():
            continue
        if len(rows) >= MAX_RECORDS:
            raise ArtifactParseError("record_limit_exceeded")
        try:
            row = json.loads(line)
        except (json.JSONDecodeError, RecursionError) as error:
            raise ArtifactParseError("invalid_json_line") from error
        if type(row) is not dict or len(row) > 64:
            raise ArtifactParseError("invalid_json_record")
        rows.append((line_number, row))
    if not rows:
        raise ArtifactParseError("invalid_json_record")
    return sha256(payload).hexdigest(), rows


def _closed_fields(row: dict, required: set[str], allowed: set[str]) -> None:
    if not required <= set(row) <= allowed or any(type(key) is not str for key in row):
        raise ArtifactParseError("unsupported_record_fields")


def _number(value, *, minimum=0, maximum=1_000_000_000_000):
    if type(value) not in {int, float} or not math.isfinite(value) or not minimum <= value <= maximum:
        raise ArtifactParseError("invalid_numeric_field")
    return value


def _integer(value, *, minimum=0, maximum=1_000_000_000_000):
    if type(value) is not int or not minimum <= value <= maximum:
        raise ArtifactParseError("invalid_integer_field")
    return value


def _ip(value) -> str:
    if type(value) is not str:
        raise ArtifactParseError("invalid_ip_field")
    try:
        return str(ip_address(value))
    except ValueError as error:
        raise ArtifactParseError("invalid_ip_field") from error


def _digest(value) -> str:
    return sha256(_field(value).encode("utf-8")).hexdigest()


def _scoped_digest(import_digest: str, value) -> str:
    return _digest(import_digest + "/" + _strict_text(value))


def _reported_time(value) -> str:
    if type(value) is not str or len(value) > 64:
        raise ArtifactParseError("invalid_reported_time")
    try:
        instant = datetime.fromisoformat(value.replace("Z", "+00:00"))
        if instant.tzinfo is None or not 1970 <= instant.year <= 2100:
            raise ValueError
        instant = instant.astimezone(timezone.utc)
    except (ValueError, TypeError, OverflowError) as error:
        raise ArtifactParseError("invalid_reported_time") from error
    return instant.isoformat(timespec="microseconds").replace("+00:00", "Z")


def _zeek_time(value) -> str:
    _number(value, minimum=0, maximum=4_102_444_800)
    try:
        return datetime.fromtimestamp(value, timezone.utc).isoformat(
            timespec="microseconds").replace("+00:00", "Z")
    except (ValueError, OverflowError, OSError) as error:
        raise ArtifactParseError("invalid_reported_time") from error


def _base_import(product: str, kind: str, line: int, import_digest: str,
                 reported_time: str, native_id) -> dict:
    return {
        "schema_version": DEFENSIVE_IMPORT_VERSION,
        "source_product": product,
        "record_kind": kind,
        "source_line": line,
        "import_sha256": import_digest,
        "reported_time": reported_time,
        "native_event_digest": _scoped_digest(import_digest, str(native_id)),
        **PASSIVE_BOUNDARY,
    }


def parse_suricata_eve(payload: bytes) -> list[dict]:
    """Import a strict alert/flow subset of supplied Suricata EVE JSON.

    Raw addresses and free-form labels are reduced to digests. The result records
    supplied facts and lineage only. It cannot qualify a detection or response.
    """
    import_digest, source = _json_objects(payload)
    common = {"timestamp", "event_type", "flow_id", "src_ip", "src_port",
              "dest_ip", "dest_port", "proto"}
    rows = []
    for line, record in source:
        kind = record.get("event_type")
        if kind not in {"alert", "flow"}:
            raise ArtifactParseError("unsupported_suricata_event_type")
        detail_key = kind
        _closed_fields(record, common | {detail_key}, common | {"event_id", detail_key})
        source_ip, destination_ip = _ip(record["src_ip"]), _ip(record["dest_ip"])
        source_port = _integer(record["src_port"], maximum=65_535)
        destination_port = _integer(record["dest_port"], maximum=65_535)
        protocol = record["proto"]
        if type(protocol) is not str or protocol.upper() not in {"TCP", "UDP", "ICMP"}:
            raise ArtifactParseError("unsupported_transport")
        _integer(record["flow_id"])
        native_id = record.get("event_id", record["flow_id"])
        if type(native_id) not in {int, str} or not str(native_id) or len(str(native_id)) > 128:
            raise ArtifactParseError("invalid_suricata_event_id")
        if type(native_id) is int:
            _integer(native_id)
        else:
            _strict_text(native_id)
        row = _base_import("suricata", kind, line, import_digest,
                           _reported_time(record["timestamp"]), native_id)
        row.update(
            source_endpoint_digest=_scoped_digest(import_digest, f"{source_ip}:{source_port}"),
            destination_endpoint_digest=_scoped_digest(import_digest, f"{destination_ip}:{destination_port}"),
            transport=protocol.lower(),
        )
        detail = record[detail_key]
        if type(detail) is not dict:
            raise ArtifactParseError("invalid_suricata_detail")
        if kind == "alert":
            required = {"action", "signature_id", "category", "severity"}
            _closed_fields(detail, required, required | {"signature"})
            if type(detail["action"]) is not str or detail["action"] not in {"allowed", "blocked"}:
                raise ArtifactParseError("unsupported_suricata_action")
            row.update(
                alert_signature_id=_integer(detail["signature_id"], maximum=2_147_483_647),
                alert_category_digest=_scoped_digest(import_digest, detail["category"]),
                reported_severity=_integer(detail["severity"], minimum=1, maximum=255),
                reported_action=detail["action"],
            )
            if "signature" in detail:
                _strict_text(detail["signature"])
        else:
            required = {"pkts_toserver", "pkts_toclient", "bytes_toserver",
                        "bytes_toclient", "state", "alerted"}
            _closed_fields(detail, required, required | {"start", "end", "reason"})
            if type(detail["alerted"]) is not bool or type(detail["state"]) is not str or detail["state"] not in {
                    "new", "established", "closed"}:
                raise ArtifactParseError("invalid_suricata_flow")
            row.update(
                packets_to_server=_integer(detail["pkts_toserver"]),
                packets_to_client=_integer(detail["pkts_toclient"]),
                bytes_to_server=_integer(detail["bytes_toserver"]),
                bytes_to_client=_integer(detail["bytes_toclient"]),
                flow_state=detail["state"],
                flow_alerted=detail["alerted"],
            )
            for key in ("start", "end"):
                if key in detail:
                    _reported_time(detail[key])
            if "reason" in detail:
                _strict_text(detail["reason"])
        rows.append(row)
    return rows


def parse_zeek_json(payload: bytes) -> list[dict]:
    """Import strict Zeek conn, dns and ssl JSON records without raw identifiers."""
    import_digest, source = _json_objects(payload)
    schemas = {
        "conn": {
            "required": {"_path", "ts", "uid", "id.orig_h", "id.orig_p",
                         "id.resp_h", "id.resp_p", "proto", "duration",
                         "orig_bytes", "resp_bytes", "conn_state"},
            "allowed": {"service"},
        },
        "dns": {
            "required": {"_path", "ts", "uid", "query", "qtype_name", "rcode_name"},
            "allowed": set(),
        },
        "ssl": {
            "required": {"_path", "ts", "uid", "server_name", "version", "cipher",
                         "established", "validation_status"},
            "allowed": set(),
        },
    }
    rows = []
    for line, record in source:
        kind = record.get("_path")
        if kind not in schemas:
            raise ArtifactParseError("unsupported_zeek_log_type")
        spec = schemas[kind]
        _closed_fields(record, spec["required"], spec["required"] | spec["allowed"])
        uid = record["uid"]
        if type(uid) is not str or not uid or len(uid) > 128:
            raise ArtifactParseError("invalid_zeek_uid")
        _strict_text(uid)
        row = _base_import("zeek", kind, line, import_digest,
                           _zeek_time(record["ts"]), uid)
        if kind == "conn":
            source_ip, destination_ip = _ip(record["id.orig_h"]), _ip(record["id.resp_h"])
            source_port = _integer(record["id.orig_p"], maximum=65_535)
            destination_port = _integer(record["id.resp_p"], maximum=65_535)
            protocol = record["proto"]
            if type(protocol) is not str or protocol not in {"tcp", "udp", "icmp"}:
                raise ArtifactParseError("unsupported_transport")
            row.update(
                source_endpoint_digest=_scoped_digest(import_digest, f"{source_ip}:{source_port}"),
                destination_endpoint_digest=_scoped_digest(import_digest, f"{destination_ip}:{destination_port}"),
                transport=protocol,
                duration_seconds=_number(record["duration"]),
                origin_bytes=_integer(record["orig_bytes"]),
                response_bytes=_integer(record["resp_bytes"]),
                connection_state=_strict_text(record["conn_state"]),
            )
            if "service" in record:
                row["service_digest"] = _scoped_digest(import_digest, record["service"])
        elif kind == "dns":
            row.update(
                query_digest=_scoped_digest(import_digest, record["query"]),
                query_type=_strict_text(record["qtype_name"]),
                response_code=_strict_text(record["rcode_name"]),
            )
        else:
            if type(record["established"]) is not bool:
                raise ArtifactParseError("invalid_zeek_tls_state")
            row.update(
                server_name_digest=_scoped_digest(import_digest, record["server_name"]),
                tls_version=_strict_text(record["version"]),
                cipher_digest=_scoped_digest(import_digest, record["cipher"]),
                established=record["established"],
                validation_status=_strict_text(record["validation_status"]),
            )
        rows.append(row)
    return rows


def parse_artifact(kind: str, payload: bytes):
    parsers = {
        "jsonl": parse_json_lines,
        "windows_event_xml": parse_windows_event_xml,
        "email_headers": parse_email_headers,
        "zip_metadata": parse_zip_metadata,
        "registry_export": parse_registry_export,
        "powershell_history": parse_powershell_history,
        "suricata_eve_jsonl": parse_suricata_eve,
        "zeek_jsonl": parse_zeek_json,
    }
    if kind in COMPLEX_BINARY_KINDS:
        raise ArtifactParseError("complex_binary_requires_admitted_external_tool")
    if kind not in parsers:
        raise ArtifactParseError("unsupported_artifact_kind")
    return parsers[kind](payload)

