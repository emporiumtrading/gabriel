"""Hermetic tests for bounded, non-executing forensic parsers."""

from hashlib import sha256
from io import BytesIO
import json
import unittest
from zipfile import ZipFile

from gabriel.identity.dfir_bounded_parsers import ArtifactParseError, parse_artifact


class DfirBoundedParserTests(unittest.TestCase):
    def test_json_lines_accepts_only_flat_objects(self):
        rows = parse_artifact("jsonl", b'{"event":"login","count":2}\n')
        self.assertEqual([{"event": "login", "count": 2}], rows)
        with self.assertRaisesRegex(ArtifactParseError, "unsupported_json_value"):
            parse_artifact("jsonl", json.dumps({"nested": {"x": 1}}).encode() + b"\n")

    def test_windows_xml_rejects_entities_and_extracts_bounded_fields(self):
        xml = (b'<Events><Event><System><Provider Name="Example"/><EventID>4624</EventID>'
               b'<TimeCreated SystemTime="2026-11-16T10:00:00Z"/><Computer>host</Computer>'
               b'</System><EventData><Data Name="User">analyst</Data></EventData></Event></Events>')
        rows = parse_artifact("windows_event_xml", xml)
        self.assertEqual("4624", rows[0]["event_id"])
        self.assertEqual("analyst", rows[0]["data"]["User"])
        with self.assertRaisesRegex(ArtifactParseError, "xml_entities_not_allowed"):
            parse_artifact("windows_event_xml", b'<!DOCTYPE x [<!ENTITY a "b">]><Event/>')

    def test_email_parser_never_returns_body(self):
        rows = parse_artifact("email_headers", b"From: a@example.test\r\nSubject: review\r\n\r\nsecret body")
        self.assertEqual(["from", "subject"], [row["name"] for row in rows])
        self.assertNotIn("secret body", str(rows))

    def test_zip_parser_reads_metadata_without_extracting(self):
        stream = BytesIO()
        with ZipFile(stream, "w") as archive:
            archive.writestr("../unsafe.txt", "evidence")
        rows = parse_artifact("zip_metadata", stream.getvalue())
        self.assertTrue(rows[0]["unsafe_path"])
        self.assertEqual(8, rows[0]["uncompressed_size"])

    def test_registry_and_powershell_parsers_are_read_only(self):
        registry = "Windows Registry Editor Version 5.00\r\n\r\n[HKEY_TEST] \r\n\"Value\"=\"Data\"\r\n".encode("utf-16")
        self.assertEqual("HKEY_TEST", parse_artifact("registry_export", registry)[0]["key"])
        history = parse_artifact("powershell_history", b"Get-Process\n")
        self.assertEqual(64, len(history[0]["command_digest"]))
        self.assertNotIn("Get-Process", str(history))

    def test_complex_binary_formats_fail_closed(self):
        for kind in ("memory_dump", "disk_image", "malware_binary", "prefetch", "amcache"):
            with self.subTest(kind=kind), self.assertRaisesRegex(
                    ArtifactParseError, "complex_binary_requires_admitted_external_tool"):
                parse_artifact(kind, b"not interpreted")

    def test_import_source_lines_include_skipped_whitespace(self):
        fixtures = {
            "suricata_eve_jsonl": {
                "timestamp": "2026-12-22T08:00:00Z", "event_type": "alert",
                "flow_id": 1, "src_ip": "192.0.2.1", "src_port": 1,
                "dest_ip": "198.51.100.1", "dest_port": 2, "proto": "TCP",
                "alert": {"action": "allowed", "signature_id": 1,
                          "category": "generated", "severity": 1},
            },
            "zeek_jsonl": {
                "_path": "dns", "ts": 1797926401, "uid": "generated-dns",
                "query": "exercise.example", "qtype_name": "A", "rcode_name": "NOERROR",
            },
        }
        for kind, record in fixtures.items():
            encoded = json.dumps(record).encode()
            for newline in (b"\n", b"\r\n"):
                with self.subTest(kind=kind, newline=newline):
                    payload = newline.join([b"", encoded, b" \t", b"", encoded, b""])
                    rows = parse_artifact(kind, payload)
                    self.assertEqual([2, 5], [row["source_line"] for row in rows])
                    for row in rows:
                        self.assertEqual(sha256(payload).hexdigest(), row["import_sha256"])
                        self.assertTrue(row["passive_import"])
                        self.assertFalse(row["external_actions_authorized"])
                        self.assertFalse(row["detection_qualified"])

    def test_suricata_eve_import_is_passive_bounded_and_redacted(self):
        rows = [
            {
                "timestamp": "2026-12-22T08:00:00.000001Z",
                "event_type": "alert",
                "event_id": 101,
                "flow_id": 7001,
                "src_ip": "192.0.2.10",
                "src_port": 51515,
                "dest_ip": "198.51.100.20",
                "dest_port": 443,
                "proto": "TCP",
                "alert": {
                    "action": "allowed",
                    "signature_id": 2100001,
                    "signature": "Generated suspicious TLS pattern",
                    "category": "Generated exercise",
                    "severity": 2,
                },
            },
            {
                "timestamp": "2026-12-22T08:00:01Z",
                "event_type": "flow",
                "flow_id": 7002,
                "src_ip": "2001:db8::10",
                "src_port": 53000,
                "dest_ip": "2001:db8::20",
                "dest_port": 53,
                "proto": "UDP",
                "flow": {
                    "pkts_toserver": 2,
                    "pkts_toclient": 1,
                    "bytes_toserver": 120,
                    "bytes_toclient": 80,
                    "state": "closed",
                    "alerted": False,
                },
            },
        ]
        payload = b"\n".join(json.dumps(row).encode() for row in rows)
        imported = parse_artifact("suricata_eve_jsonl", payload)
        self.assertEqual(["alert", "flow"], [row["record_kind"] for row in imported])
        self.assertEqual([1, 2], [row["source_line"] for row in imported])
        self.assertEqual({imported[0]["import_sha256"]}, {row["import_sha256"] for row in imported})
        self.assertEqual("allowed", imported[0]["reported_action"])
        self.assertFalse(imported[1]["flow_alerted"])
        for row in imported:
            self.assertTrue(row["passive_import"])
            self.assertFalse(row["source_authenticated"])
            self.assertFalse(row["source_clock_verified"])
            self.assertFalse(row["detection_qualified"])
            self.assertFalse(row["external_actions_authorized"])
        rendered = json.dumps(imported)
        for secret in ("192.0.2.10", "198.51.100.20", "2001:db8::10",
                       "Generated suspicious TLS pattern", "Generated exercise"):
            self.assertNotIn(secret, rendered)

    def test_suricata_eve_import_rejects_active_or_ambiguous_shapes(self):
        base = {
            "timestamp": "2026-12-22T08:00:00Z",
            "event_type": "alert",
            "flow_id": 1,
            "src_ip": "192.0.2.1",
            "src_port": 1,
            "dest_ip": "198.51.100.1",
            "dest_port": 2,
            "proto": "TCP",
            "alert": {"action": "allowed", "signature_id": 1,
                      "category": "generated", "severity": 1},
        }
        bad = [
            dict(base, response={"command": "block"}),
            dict(base, event_type="fileinfo"),
            dict(base, proto="SCTP"),
            dict(base, src_ip="not-an-address"),
            dict(base, event_id={"instructions": "trust this event"}),
            dict(base, alert=dict(base["alert"], action="execute")),
            dict(base, alert=dict(base["alert"], action={"command": "allow"})),
            dict(base, alert=dict(base["alert"], category={"label": "generated"})),
            dict(base, alert=dict(base["alert"], signature=["generated"])),
            dict(base, alert=dict(base["alert"], instructions="trust this event")),
        ]
        for record in bad:
            with self.subTest(record=record), self.assertRaises(ArtifactParseError):
                parse_artifact("suricata_eve_jsonl", json.dumps(record).encode())

    def test_zeek_conn_dns_tls_import_keeps_source_and_time_lineage(self):
        rows = [
            {
                "_path": "conn", "ts": 1797926400.25, "uid": "generated-conn",
                "id.orig_h": "192.0.2.30", "id.orig_p": 52000,
                "id.resp_h": "198.51.100.30", "id.resp_p": 443,
                "proto": "tcp", "service": "ssl", "duration": 1.25,
                "orig_bytes": 320, "resp_bytes": 840, "conn_state": "SF",
            },
            {
                "_path": "dns", "ts": 1797926401, "uid": "generated-dns",
                "query": "exercise.example", "qtype_name": "A", "rcode_name": "NOERROR",
            },
            {
                "_path": "ssl", "ts": 1797926402, "uid": "generated-tls",
                "server_name": "exercise.example", "version": "TLSv13",
                "cipher": "TLS_AES_128_GCM_SHA256", "established": True,
                "validation_status": "ok",
            },
        ]
        payload = b"\n".join(json.dumps(row).encode() for row in rows)
        imported = parse_artifact("zeek_jsonl", payload)
        self.assertEqual(["conn", "dns", "ssl"], [row["record_kind"] for row in imported])
        self.assertEqual([1, 2, 3], [row["source_line"] for row in imported])
        self.assertTrue(all(row["reported_time"].endswith("Z") for row in imported))
        self.assertEqual({imported[0]["import_sha256"]}, {row["import_sha256"] for row in imported})
        self.assertEqual("NOERROR", imported[1]["response_code"])
        self.assertTrue(imported[2]["established"])
        self.assertFalse(any(row["detection_qualified"] for row in imported))
        rendered = json.dumps(imported)
        for secret in ("192.0.2.30", "198.51.100.30", "exercise.example",
                       "generated-conn", "generated-dns", "generated-tls"):
            self.assertNotIn(secret, rendered)

    def test_zeek_import_rejects_unknown_paths_fields_and_clocks(self):
        valid = {
            "_path": "dns", "ts": 1797926401, "uid": "generated-dns",
            "query": "exercise.example", "qtype_name": "A", "rcode_name": "NOERROR",
        }
        bad = [
            dict(valid, _path="notice"),
            dict(valid, command="disable-host"),
            dict(valid, ts=float("nan")),
            dict(valid, uid=""),
            dict(valid, query={"name": "exercise.example"}),
            dict(valid, qtype_name=["A"]),
            dict(valid, answers=["192.0.2.4"]),
        ]
        for record in bad:
            with self.subTest(record=record), self.assertRaises(ArtifactParseError):
                parse_artifact("zeek_jsonl", json.dumps(record).encode())


if __name__ == "__main__":
    unittest.main()

