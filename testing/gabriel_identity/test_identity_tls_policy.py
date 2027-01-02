"""Check the certificate verification assumptions of the identity image assessment."""
import ssl

import pytest

from gabriel.identity.model_transport import _connection
from testing.gabriel_identity.tls_lab import certificates


def test_provider_rejects_untrusted_chain(tmp_path, monkeypatch):
    monkeypatch.delenv("GABRIEL_AI_EGRESS_PROXY", raising=False)
    client = _connection("localhost")._context
    assert client.verify_mode == ssl.CERT_REQUIRED and client.check_hostname
    files = certificates(tmp_path)
    server = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    server.load_cert_chain(files["server.pem"], files["server.key"])

    # Pass a correctly named certificate signed by an unknown CA over in-memory TLS.
    incoming, outgoing = ssl.MemoryBIO(), ssl.MemoryBIO()
    peer = server.wrap_bio(outgoing, incoming, server_side=True)
    local = client.wrap_bio(incoming, outgoing, server_hostname="localhost")
    with pytest.raises(ssl.SSLWantReadError):
        local.do_handshake()
    with pytest.raises(ssl.SSLWantReadError):
        peer.do_handshake()
    with pytest.raises(ssl.SSLCertVerificationError):
        local.do_handshake()
