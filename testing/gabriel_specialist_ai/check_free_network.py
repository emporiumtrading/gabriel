"""Test the proxy allowlist and TLS without sending an HTTP request to a provider."""
import http.client
import sys
from gabriel.identity.model_routes import FREE_HOSTS
from gabriel.identity.model_transport import _connection

host = FREE_HOSTS[sys.argv[1]]
for denied in ({'openrouter.ai','api.deepinfra.com',*FREE_HOSTS.values()} - {host}):
    conn = http.client.HTTPConnection('ai-egress-proxy',8085,timeout=5)
    try:
        conn.request('CONNECT',denied+':443')
        if conn.getresponse().status != 403:
            raise SystemExit('Unexpected proxy permission. Stopped.')
    finally:
        conn.close()
conn = _connection(host)
try:
    conn.connect()
    print(host,conn.sock.version(),'verified. Alternate provider hosts denied.')
finally:
    conn.close()
