"""Fixed-host AI egress proxy admission and tunnel bounds."""
import http.client
import socket
import threading

import pytest

from gabriel.identity import ai_egress_proxy as proxy
from gabriel.toolbus import BoundedServer


def collect(sock,count):
    body=b''
    while len(body)<count:
        chunk=sock.recv(count-len(body))
        if not chunk:break
        body+=chunk
    return body


def test_connect_targets_are_exactly_the_reviewed_provider_endpoints():
    assert proxy.approved_target('openrouter.ai:443')=='openrouter.ai'
    assert proxy.approved_target('api.deepinfra.com:443')=='api.deepinfra.com'
    for target in ('example.com:443','openrouter.ai:444','OPENROUTER.AI:443','openrouter.ai','openrouter.ai.evil.example:443','openrouter.ai:443/path'):
        assert proxy.approved_target(target) is None


def test_relay_forwards_bidirectional_bytes_within_limits():
    client,client_peer=socket.socketpair()
    upstream,upstream_peer=socket.socketpair()
    thread=threading.Thread(target=proxy.relay,args=(client,upstream),kwargs=dict(byte_limit=1024,seconds=2),daemon=True)
    thread.start()
    client_peer.settimeout(1)
    upstream_peer.settimeout(1)
    client_peer.sendall(b'client')
    assert collect(upstream_peer,6)==b'client'
    upstream_peer.sendall(b'upstream')
    assert collect(client_peer,8)==b'upstream'
    client_peer.close()
    upstream_peer.close()
    thread.join(2)
    assert not thread.is_alive()


def test_relay_closes_after_forwarding_at_most_the_byte_limit():
    client,client_peer=socket.socketpair()
    upstream,upstream_peer=socket.socketpair()
    thread=threading.Thread(target=proxy.relay,args=(client,upstream),kwargs=dict(byte_limit=4,seconds=2),daemon=True)
    thread.start()
    upstream_peer.settimeout(1)
    client_peer.sendall(b'abcdef')
    assert collect(upstream_peer,4)==b'abcd'
    assert upstream_peer.recv(1)==b''
    client_peer.close()
    upstream_peer.close()
    thread.join(2)
    assert not thread.is_alive()


def test_connect_admits_exact_provider_and_relays_bytes(monkeypatch):
    upstream,provider_peer=socket.socketpair()
    connections=[]
    real_create_connection=socket.create_connection
    def create_connection(address,timeout=None,*args):
        if address==('openrouter.ai',443):
            connections.append((address,timeout))
            return upstream
        return real_create_connection(address,timeout,*args)
    monkeypatch.setattr(proxy.socket,'create_connection',create_connection)
    server=BoundedServer(('127.0.0.1',0),proxy.Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    client=http.client.HTTPConnection('127.0.0.1',server.server_address[1],timeout=3)
    client.set_tunnel('openrouter.ai',443)
    client.connect()
    assert connections==[(('openrouter.ai',443),10)]
    provider_peer.settimeout(1)
    client.sock.sendall(b'ping')
    assert collect(provider_peer,4)==b'ping'
    provider_peer.sendall(b'pong')
    assert collect(client.sock,4)==b'pong'
    client.close()
    provider_peer.close()
    server.shutdown()
    server.server_close()
    thread.join(2)


@pytest.mark.parametrize('host',('example.com','OPENROUTER.AI'))
def test_connect_rejects_unreviewed_or_inexact_targets_before_network(monkeypatch,host):
    real_create_connection=socket.create_connection
    def create_connection(address,timeout=None,*args):
        if address[0] in {'127.0.0.1','localhost'}:
            return real_create_connection(address,timeout,*args)
        raise AssertionError('provider network attempted')
    monkeypatch.setattr(proxy.socket,'create_connection',create_connection)
    server=BoundedServer(('127.0.0.1',0),proxy.Handler)
    thread=threading.Thread(target=server.serve_forever,daemon=True)
    thread.start()
    client=http.client.HTTPConnection('127.0.0.1',server.server_address[1],timeout=3)
    client.set_tunnel(host,443)
    with pytest.raises(OSError,match='Tunnel connection failed: 403'):
        client.connect()
    client.close()
    server.shutdown()
    server.server_close()
    thread.join(2)
