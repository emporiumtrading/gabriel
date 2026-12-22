"""Fixed-host CONNECT proxy for explicitly admitted AI provider endpoints."""
import http.client
from http.server import BaseHTTPRequestHandler
import json
import select
import socket
import sys
from time import monotonic

from gabriel.toolbus import BoundedServer

PORT=8085
PROVIDER_HOSTS={'openrouter.ai','api.deepinfra.com'}
MAX_TUNNEL_BYTES=16*1024*1024
MAX_TUNNEL_SECONDS=45


def approved_target(value):
    if type(value) is not str or not value.endswith(':443'):
        return None
    host=value[:-4]
    return host if host in PROVIDER_HOSTS else None


def close(sock):
    try: sock.close()
    except OSError: pass


def relay(client,upstream,byte_limit=MAX_TUNNEL_BYTES,seconds=MAX_TUNNEL_SECONDS):
    deadline=monotonic()+seconds
    total=0
    pair={client:upstream,upstream:client}
    try:
        client.settimeout(3)
        upstream.settimeout(3)
        while total<byte_limit:
            remaining=deadline-monotonic()
            if remaining<=0:return
            ready,_,_=select.select(list(pair),[],[],remaining)
            if not ready:return
            for source in ready:
                allowance=byte_limit-total
                try: body=source.recv(min(65536,allowance+1))
                except OSError:return
                if not body:return
                forwarded=body[:allowance]
                total+=len(body)
                try:
                    if forwarded:pair[source].sendall(forwarded)
                except OSError:return
                if len(body)>allowance:return
    finally:
        close(client)
        close(upstream)


class Handler(BaseHTTPRequestHandler):
    protocol_version='HTTP/1.1'

    def log_message(self,*args):
        pass

    def reply(self,status,event):
        body=json.dumps(dict(event=event),separators=(',',':')).encode()
        self.send_response(status)
        self.send_header('Content-Type','application/json')
        self.send_header('Content-Length',str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path!='/health':
            self.close_connection=True
            self.reply(404,'unknown_endpoint')
            return
        self.reply(200,'ok')

    def do_CONNECT(self):
        host=approved_target(self.path)
        if host is None:
            self.close_connection=True
            self.reply(403,'ai_egress_target_denied')
            return
        try: upstream=socket.create_connection((host,443),timeout=10)
        except OSError:
            self.close_connection=True
            self.reply(502,'ai_egress_provider_unresolved')
            return
        self.send_response(200,'Connection Established')
        self.end_headers()
        self.wfile.flush()
        self.close_connection=True
        relay(self.connection,upstream)


def health():
    client=http.client.HTTPConnection('127.0.0.1',PORT,timeout=2)
    try:
        client.request('GET','/health')
        response=client.getresponse()
        response.read()
        return response.status==200
    except (OSError,http.client.HTTPException):
        return False
    finally: client.close()


def main():
    if len(sys.argv)==2 and sys.argv[1]=='health':
        raise SystemExit(0 if health() else 1)
    if len(sys.argv)==3 and sys.argv[1]=='--free-only':
        from gabriel.identity.model_routes import FREE_HOSTS
        if sys.argv[2] not in FREE_HOSTS:
            raise SystemExit(2)
        # Replace the allowlist for this isolated proxy process only.
        PROVIDER_HOSTS.clear()
        PROVIDER_HOSTS.add(FREE_HOSTS[sys.argv[2]])
    elif len(sys.argv)!=1:
        raise SystemExit(2)
    with BoundedServer(('0.0.0.0',PORT),Handler,workers=4) as server:
        server.serve_forever()


if __name__=='__main__':
    main()
