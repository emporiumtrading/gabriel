"""Offline replay of historical examples. Use the original hashes and a fake client."""
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import Mock, patch

import approved_trial as runner
import test_approved_trial as tests
import trial


class ArchiveTests(unittest.TestCase):
    def test_historical_authorization_rejects_new_input_before_any_client_call(self):
        client = Mock()
        if hasattr(trial, "EXAMPLES"):
            # The October 12-role generator must refuse today's expanded roster.
            self.assertLess(set(trial.EXAMPLES), set(trial.ROLES))
            with self.assertRaises(AssertionError):
                trial.export()
        else:
            current = trial.export()
            # The example bodies are unchanged. The model route configuration
            # differs, which must independently prevent use of the old approval.
            self.assertEqual(runner.digest(current["requests"]), runner.REQUESTS)
            self.assertNotEqual(runner.digest(current["configuration"]), runner.CONFIG)
            with self.assertRaisesRegex(runner.ProbeError, "approved_request_packet_mismatch"):
                runner.run(client, current)
        client.request.assert_not_called()

    def test_recomputing_a_modified_packet_cannot_grant_authorization(self):
        # Even a consistent local export must match the immutable approved digest.
        packet = fixture()
        packet["requests"][0]["body"]["model"] = "example-unapproved"
        packet["requests"][0]["body_sha256"] = runner.digest(packet["requests"][0]["body"])
        packet["request_set_sha256"] = runner.digest(packet["requests"])
        client = Mock()
        with patch.object(runner, "export", return_value=packet):
            with self.assertRaisesRegex(runner.ProbeError, "approved_request_packet_mismatch"):
                runner.run(client, packet)
        client.request.assert_not_called()


def fixture():
    # Reparse on every call to avoid mutations passing from a test to its verifier.
    return json.loads(archive)


if __name__ == "__main__":
    archive = Path("/packet.json").read_bytes()
    packet = fixture()
    if (runner.digest(packet["requests"]) != runner.REQUESTS
            or packet["request_set_sha256"] != runner.REQUESTS
            or packet["live_calls_made"] != 0 or packet["production_admission"] is not False):
        sys.exit("Historical packet mismatch")

    def check(suite, count):
        outcome = unittest.TextTestRunner(verbosity=2).run(suite)
        if outcome.testsRun != count or not outcome.wasSuccessful() or outcome.skipped:
            sys.exit("Incomplete historical regression")

    # Run negative tests against the current implementation before fixture replay.
    check(unittest.defaultTestLoader.loadTestsFromTestCase(ArchiveTests), 2)
    # Change only the test input source. Keep the original authorization hashes,
    # request comparisons, accounting and response checks in the real verifier.
    with patch.object(runner, "export", fixture), patch.object(tests, "export", fixture):
        runner.verify(packet)
        check(unittest.defaultTestLoader.loadTestsFromModule(tests), 8)
