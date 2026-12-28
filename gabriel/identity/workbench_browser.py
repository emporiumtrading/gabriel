"""Per-tab browser pairing for the private loopback workbench."""
import hmac
from hashlib import sha256
import json
from pathlib import Path
import re
import secrets
import time
from urllib.parse import urlsplit

from gabriel.identity.browser_gateway import BrowserGateway, extension_origin, ticket_digest
from gabriel.identity.browser_sessions import VERSION, approved_context
from gabriel.identity.checkpoints import _unique
from gabriel.identity.service import AccessDenied, IdentityError, IdentityUnavailable

OFFER = '/v1/browser/workbench-offer'
LOCAL_OPERATIONS = frozenset({'claim', 'heartbeat', 'observe', 'status', 'receipts', 'disconnect'})


def extension_package():
    """Only distribute the matching package produced by this image's build."""
    try:
        meta=json.loads(Path(__file__).with_name('gabriel-browser.json').read_text(encoding='utf-8'))
        archive=Path(__file__).with_name('gabriel-browser.zip')
        if (not isinstance(meta,dict) or meta.get('schema_version')!=1 or meta.get('version')!=VERSION
                or not 0<archive.stat().st_size<=2*1024*1024):
            return None
        data=archive.read_bytes()
        checksum=sha256(data).hexdigest()
        if meta.get('sha256')!=checksum:
            return None
        return VERSION,checksum,data
    except (OSError,ValueError):
        return None


class WorkbenchBrowser:
    def __init__(self, service, token, target):
        self.service, self._token, self.target = service, token, target
        self.enabled = urlsplit(target).hostname in {'localhost', '127.0.0.1'}
        self.case_id = self.origin = self.context = self.gateway = self._digest = None
        self._deadline = 0
        self.previous = []
        self.room = None
        self.discovery = False
        self._offer_attempts = 0

    def start(self, case_id, origin):
        if not self.enabled:
            raise AccessDenied('pairing_only_on_private_loopback')
        try:
            origin = extension_origin(origin)
        except ValueError:
            raise AccessDenied('invalid_gabriel_extension_id') from None
        self.stop()
        ticket = 'gbc1_' + secrets.token_urlsafe(32)
        self.case_id, self.origin, self._digest = case_id, origin, ticket_digest(ticket)
        self._offer_attempts = 0
        self.offer_id = secrets.token_hex(16)
        self._deadline = time.monotonic() + 180
        return ticket

    def pending(self):
        return self._digest is not None and time.monotonic() < self._deadline

    def matches_offer(self, ticket, origin):
        if not self.pending() or origin!=self.origin:
            return False
        try:
            digest=ticket_digest(ticket)
        except AccessDenied:
            return False
        return hmac.compare_digest(digest,self._digest)

    def matches_claim(self, ticket, origin):
        if not self.gateway or origin!=self.origin:
            return False
        try:
            digest=ticket_digest(ticket)
        except AccessDenied:
            return False
        return hmac.compare_digest(digest,self.gateway._ticket)

    def additional(self, case_id):
        if (not self.discovery or self.case_id != case_id or not self.gateway
                or not self.gateway._claimed or len(self.previous) >= 7):
            raise AccessDenied('active_discovery_pairing_required')
        other = WorkbenchBrowser(self.service,self._token,self.target)
        ticket = other.start(case_id,self.origin)
        other.previous = [*self.previous,self]
        other.room = self.room
        self.previous = []
        return other,ticket

    def confirm(self, case_id, *, discovery=False, autonomous=False, view_memory=False, extended=False):
        if self.case_id != case_id or not self.pending() or self.context is None or self.gateway:
            raise AccessDenied('fresh_browser_offer_required')
        # These are ordinary auditable browser-task and case-bound lease operations.
        if self.previous and not discovery:
            raise AccessDenied('discovery_confirmation_required')
        if autonomous and (not discovery or self.previous and not self.room):
            raise AccessDenied('fresh_investigation_required')
        if self.room and not autonomous:
            raise AccessDenied('investigation_scope_changed')
        ttl = 900 if discovery else 300
        task = self.service.create_browser_task(self._token, 'Workbench browser capture', ttl_seconds=ttl, max_steps=32 if discovery else 8)
        lease = self.service.issue_browser_lease(self._token, task['id'], case_id, self.context, share_observations=True,
            ttl_seconds=ttl, monitoring_approved=discovery, discovery_approved=discovery)
        self.discovery = discovery
        self.gateway = BrowserGateway(self.service, self._token, lease.token, {
            'endpoint': self.target, 'extension_origin': self.origin, 'context': self.context,
            'ticket_digest': self._digest, 'lease_id': str(lease.id), 'expires_at': str(lease.expires_at)
        })
        self._digest = None

        if autonomous:
            from gabriel.identity.local_investigation import LocalRoom
            if not self.room:self.room=LocalRoom(case_id)
            if extended:
                self.room.approve_extended_lease(lease.id)
            self.gateway.local_room=self.room
            self.gateway.view_memory_allowed=view_memory is True

    def stop(self):
        if self.room:self.room.close()
        failed = []
        for pairing in self.previous:
            try:
                pairing.stop()
            except IdentityError:
                failed.append(pairing)
        self.previous = failed
        if self.gateway:
            # Retain state if revocation fails so the analyst can retry. Never report success on uncertainty.
            self.service.revoke_browser_lease(self._token, self.gateway.lease_id)
        if failed:
            raise AccessDenied('group_revocation_unconfirmed')
        self.discovery = False
        self.clear()

    def clear(self):
        self.room=None
        self.case_id = self.origin = self.context = self.gateway = self._digest = None
        self._deadline = 0

    def handle(self, environ, start_response):
        path = environ.get('PATH_INFO', '')
        gateway, configured_origin = self.gateway, self.origin
        request_origin = environ.get('HTTP_ORIGIN', '')
        headers = [('Content-Type', 'application/json'), ('Cache-Control', 'no-store'),
                   ('X-Content-Type-Options', 'nosniff'), ('Referrer-Policy', 'no-referrer'), ('Vary', 'Origin')]
        accepted_origin = self.enabled and configured_origin and request_origin == configured_origin
        if accepted_origin:
            headers += [('Access-Control-Allow-Origin', request_origin), ('Access-Control-Allow-Headers', 'Content-Type'),
                        ('Access-Control-Allow-Methods', 'POST, OPTIONS')]
        status, result = '403 Forbidden', {'status': 'denied'}
        try:
            if (not accepted_origin or environ.get('wsgi.url_scheme') != 'https'
                    # Chromium may label a permitted extension fetch as "none".
                    # The exact registered extension Origin is still mandatory.
                    or environ.get('HTTP_SEC_FETCH_SITE') not in {None, 'none', 'cross-site'}
                    or environ.get('HTTP_HOST') != urlsplit(self.target).netloc
                    or environ.get('QUERY_STRING') or environ.get('HTTP_COOKIE')
                    or environ.get('HTTP_FORWARDED') or any(k.startswith('HTTP_X_FORWARDED_') for k in environ)
                    or environ.get('HTTP_CONTENT_ENCODING') or environ.get('HTTP_TRANSFER_ENCODING')):
                raise AccessDenied('workbench_browser_boundary_denied')
            if path != OFFER:
                op = path.removeprefix('/v1/browser/')
                if self.room and self.room.closed and op!='disconnect':
                    raise AccessDenied('investigation_stopped')
                if not gateway or (op not in LOCAL_OPERATIONS and not (self.discovery and op in {
                        'navigation-plan','navigation-prepare','navigation-complete','events-review',
                        'specialists-review','text-review','orientation-review'})):
                    raise AccessDenied('workbench_browser_pairing_required')
                return gateway(environ, start_response)
            if not self.pending() or self.context is not None or self.gateway:
                raise AccessDenied('workbench_browser_offer_closed')
            method = environ.get('REQUEST_METHOD')
            if method == 'OPTIONS':
                if (environ.get('HTTP_ACCESS_CONTROL_REQUEST_METHOD') != 'POST'
                        or environ.get('HTTP_ACCESS_CONTROL_REQUEST_HEADERS', '').strip().lower() not in {'', 'content-type'}):
                    raise AccessDenied('invalid_browser_offer_preflight')
                status, result = '200 OK', {'status': 'preflight'}
            else:
                length = environ.get('CONTENT_LENGTH', '')
                if (method != 'POST' or environ.get('CONTENT_TYPE') != 'application/json'
                        or not re.fullmatch(r'[0-9]{1,4}', length) or not 2 <= int(length) <= 4096):
                    raise AccessDenied('invalid_browser_offer')
                self._offer_attempts += 1
                if self._offer_attempts > 20:
                    raise AccessDenied('browser_offer_request_budget')
                raw = environ['wsgi.input'].read(int(length))
                if len(raw) != int(length):
                    raise AccessDenied('incomplete_browser_offer')
                body = json.loads(raw, object_pairs_hook=_unique)
                if (not isinstance(body, dict) or set(body) != {'ticket', 'context'}
                        or not hmac.compare_digest(ticket_digest(body['ticket']), self._digest)):
                    raise AccessDenied('invalid_browser_offer')
                self.context = approved_context(body['context'])
                status, result = '200 OK', {'status': 'ok', 'result': {'offered': True}}
        except IdentityUnavailable:
            status = '503 Service Unavailable'
        except (IdentityError, ValueError, TypeError, KeyError, OSError, UnicodeError, RecursionError):
            pass
        data = json.dumps(result).encode()
        start_response(status, headers + [('Content-Length', str(len(data)))])
        return [data]
