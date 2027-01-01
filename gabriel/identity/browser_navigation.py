"""Backend transition protocol; no console contract is production-admitted.

A separate explicit navigation grant adds bounded navigation authority to the
paired observation task. This service never drives a browser or authenticates
to an external system; completion is an unverified browser context claim.
"""
import re
from urllib.parse import urlsplit,unquote,parse_qsl
from uuid import uuid4

from gabriel.identity.browser_observations import BrowserObservationService
from gabriel.identity.browser_sessions import CONTEXT_FIELDS,approved_context
from gabriel.identity.cases import iso
from gabriel.identity.service import AccessDenied,InvalidIdentityInput,_audit,_digest,connection,identifier
from gabriel.identity.specialist_contracts import digest
from gabriel.identity.tasks import task_record,available

CONTRACTS={}
OPERATOR_PAGES='operator-reviewed-pages-v1'
DISCOVERED_PAGES='operator-discovered-readonly-v1'


ACTION_WORDS=frozenset('logout signout delete remove disable enable execute apply save create reset reboot shutdown terminate block unblock approve revoke edit settings configuration'.split())
CONTROL_KEY_WORDS=ACTION_WORDS|frozenset('action method operation command cmd confirm submit do exec run'.split())
COMPACT_CONTROL_WORDS=frozenset('logout signout delete remove disable enable execute apply save create reset reboot shutdown terminate block unblock approve revoke action method operation command cmd confirm submit'.split())


def decoded_repeated(value):
    decoded=value
    try:
        for _ in range(4):
            following=unquote(decoded,errors='strict')
            if following==decoded:break
            decoded=following
    except (UnicodeError,ValueError):
        raise AccessDenied('navigation_readonly_route_required') from None
    return decoded


def route_words(value):
    value=re.sub(r'(?<=[a-z0-9])(?=[A-Z])',' ',value)
    value=re.sub(r'(?<=[A-Z])(?=[A-Z][a-z])',' ',value)
    return frozenset(part for part in re.split(r'[^a-z0-9]+',value.lower()) if part)


def dangerous_route_text(value):
    return bool(route_words(decoded_repeated(value))&ACTION_WORDS)


def dangerous_control_key(value):
    decoded=decoded_repeated(value)
    if route_words(decoded)&CONTROL_KEY_WORDS:return True
    compact=re.sub(r'[^a-z0-9]+','',decoded.lower())
    return any(word in compact for word in COMPACT_CONTROL_WORDS)


def query_parameters(parsed):
    fragment_query=parsed.fragment.split('?',1)[1] if '?' in parsed.fragment else ''
    try:
        return (parse_qsl(parsed.query,keep_blank_values=True,max_num_fields=16)+
            parse_qsl(fragment_query,keep_blank_values=True,max_num_fields=16))
    except ValueError:
        raise AccessDenied('navigation_readonly_route_required') from None


def readonly_page(url):
    parsed=urlsplit(url)
    if (dangerous_route_text(parsed.path) or dangerous_route_text(parsed.query) or dangerous_route_text(parsed.fragment)
            or any(dangerous_control_key(key) for key,_ in query_parameters(parsed))):
        raise AccessDenied('navigation_readonly_route_required')



def context_of(row):
    return approved_context({key:str(row[key]) if key in {'document_id','installation_id'} else row[key] for key in CONTEXT_FIELDS})


def pending_navigation(conn,organization_id,lease_id):
    return conn.execute('''SELECT i.id FROM gabriel_identity.browser_navigation_intents i
        JOIN gabriel_identity.browser_navigation_grants g ON (g.organization_id,g.id)=(i.organization_id,i.grant_id)
        WHERE g.organization_id=%s AND g.lease_id=%s AND NOT EXISTS
        (SELECT 1 FROM gabriel_identity.browser_navigation_commits c
         WHERE (c.organization_id,c.intent_id)=(i.organization_id,i.id)) LIMIT 1''',(organization_id,lease_id)).fetchone()


def contract(version,urls,context):
    if not isinstance(version,str) or version not in CONTRACTS and version not in {OPERATOR_PAGES,DISCOVERED_PAGES}:
        raise AccessDenied('navigation_contract_not_admitted')
    if type(urls) is not list or not 1<=len(urls)<=20 or any(type(url) is not str for url in urls) or len(set(urls))!=len(urls):
        raise InvalidIdentityInput('invalid_navigation_destinations')
    original=urlsplit(context['page_url'])
    for url in urls:
        approved_context(dict(context,page_url=url))
        parsed=urlsplit(url)
        path=parsed.path+('#'+parsed.fragment if parsed.fragment else '')
        if version in {OPERATOR_PAGES,DISCOVERED_PAGES}: readonly_page(url)
        if (parsed.scheme,parsed.netloc)!=(original.scheme,original.netloc) or version not in {OPERATOR_PAGES,DISCOVERED_PAGES} and path not in CONTRACTS[version]:
            raise AccessDenied('navigation_destination_not_admitted')
    return urls


def public_intent(row,committed=False):
    return dict(id=str(row['id']),grant_id=str(row['grant_id']),sequence=row['sequence'],
        destination_url=row['destination_url'],source_context=row['source_context'],expires_at=iso(row['expires_at']),
        state='completed' if committed else 'prepared',dispatch_performed=False,source_verified=False)


class BrowserNavigationService(BrowserObservationService):
    def review_console_orientation(self,human,peer,context,observation_id,snapshot):
        from gabriel.identity.console_orientation import process
        return process(self,human,peer,context,observation_id,snapshot)

    def review_browser_text(self,human,peer,context,observation_id):
        from gabriel.identity.browser_text_review import process
        return process(self,human,peer,context,observation_id)

    def review_browser_specialists(self,human,peer,context,observation_id):
        from gabriel.identity.browser_specialists import process
        return process(self,human,peer,context,observation_id)

    def review_browser_events(self,human,peer,context,observation_id):
        from gabriel.identity.browser_events import process
        return process(self,human,peer,context,observation_id)

    def navigation_plan(self,human,peer,context):
        with connection(self._dsn) as conn:
            p,lease=self._actor(conn,human,peer)
            self._browser_context(lease,context)
            grant,_=self._grant(conn,p,lease)
            if pending_navigation(conn,p.organization_id,lease['id']):
                raise AccessDenied('navigation_outcome_unresolved')
            _audit(conn,'browser.navigation_plan_read',p,grant['id'])
            return dict(id=str(grant['id']),contract_version=grant['contract_version'],destinations=grant['destinations'],
                max_moves=grant['max_moves'],monitoring_approved=lease['scheduled_review_enabled'],expires_at=iso(grant['expires_at']),sharing_approved=lease['intake_enabled'],source_verified=False)

    def gateway_context(self,conn,p,lease,initial_context):
        current=context_of(lease)
        if current==initial_context: return current
        grant,_=self._grant(conn,p,lease)
        if grant['initial_context_digest']!=digest(initial_context):
            raise AccessDenied('gateway_navigation_anchor_mismatch')
        receipt=conn.execute('''SELECT r.context,r.context_digest FROM gabriel_identity.browser_navigation_commits c
            JOIN gabriel_identity.browser_navigation_receipts r USING (organization_id,intent_id)
            JOIN gabriel_identity.browser_navigation_intents i ON (i.organization_id,i.id)=(c.organization_id,c.intent_id)
            WHERE i.organization_id=%s AND i.grant_id=%s ORDER BY i.sequence DESC LIMIT 1''',
            (p.organization_id,grant['id'])).fetchone()
        if not receipt or receipt['context']!=current or receipt['context_digest']!=digest(current):
            raise AccessDenied('gateway_navigation_receipt_required')
        return current

    def _actor(self,conn,human,peer):
        preliminary=self._principal(conn,human)
        from gabriel.identity.browser_sessions import browser_digest
        hint=conn.execute('SELECT organization_id,issued_by,human_session_digest FROM gabriel_identity.browser_leases WHERE token_digest=%s',
                          (browser_digest(peer),)).fetchone()
        if not hint or (hint['organization_id'],hint['issued_by'],hint['human_session_digest'])!=(preliminary.organization_id,preliminary.user_id,_digest(human)):
            raise AccessDenied('navigation_original_operator_required')
        p=self._human(conn,human,write=True)
        _,lease=self._browser(conn,peer)
        if lease['organization_id']!=p.organization_id or lease['issued_by']!=p.user_id or lease['human_session_digest']!=_digest(human):
            raise AccessDenied('navigation_original_operator_required')
        return p,lease

    def _grant(self,conn,p,lease):
        grant=conn.execute('SELECT * FROM gabriel_identity.browser_navigation_grants WHERE organization_id=%s AND lease_id=%s',
            (p.organization_id,lease['id'])).fetchone()
        at=conn.execute('SELECT clock_timestamp() AS t').fetchone()['t']
        if not grant or grant['expires_at']<=at or conn.execute('SELECT 1 FROM gabriel_identity.browser_navigation_stops WHERE organization_id=%s AND grant_id=%s',
                                                             (p.organization_id,grant['id'])).fetchone():
            raise AccessDenied('navigation_grant_not_active')
        contract(grant['contract_version'],grant['destinations'],context_of(lease))
        return grant,at

    def grant_navigation(self,human,peer,request_id,version,destinations,*,max_moves=10,discovery_views=20):
        from psycopg.types.json import Jsonb
        request_id=identifier(request_id)
        if type(discovery_views) is not int or discovery_views not in (20,32) or (discovery_views == 32 and version != DISCOVERED_PAGES):
            raise InvalidIdentityInput('invalid_discovery_limit')
        if type(max_moves) is not int or not 1<=max_moves<=1000: raise InvalidIdentityInput('invalid_navigation_limit')
        with connection(self._dsn) as conn:
            p,lease=self._actor(conn,human,peer)
            task=task_record(conn,p.organization_id,lease['task_id']);available(task)
            if max_moves>20 and not lease['scheduled_review_enabled']: raise AccessDenied('scheduled_navigation_consent_required')
            if version==DISCOVERED_PAGES and not lease['scheduled_review_enabled']: raise AccessDenied('discovery_consent_required')
            contract(version,destinations,context_of(lease))
            old=conn.execute('SELECT * FROM gabriel_identity.browser_navigation_grants WHERE organization_id=%s AND lease_id=%s',
                (p.organization_id,lease['id'])).fetchone()
            if old:
                if (old['request_id'],old['contract_version'],old['destinations'],old['max_moves'],old['discovery_views'])!=(request_id,version,destinations,max_moves,discovery_views):
                    raise AccessDenied('navigation_grant_conflict')
                _audit(conn,'browser.navigation_grant_replayed',p,old['id'])
                return dict(id=str(old['id']),max_moves=old['max_moves'],expires_at=iso(old['expires_at']))
            row=conn.execute('''INSERT INTO gabriel_identity.browser_navigation_grants
                (organization_id,id,lease_id,request_id,created_by,contract_version,destinations,initial_context_digest,max_moves,expires_at,discovery_views)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s) RETURNING *''',
                (p.organization_id,uuid4(),lease['id'],request_id,p.user_id,version,Jsonb(destinations),digest(context_of(lease)),max_moves,lease['expires_at'],discovery_views)).fetchone()
            _audit(conn,'browser.navigation_granted',p,row['id'])
            return dict(id=str(row['id']),max_moves=max_moves,expires_at=iso(row['expires_at']))

    def prepare_navigation(self,human,peer,request_id,destination_url):
        from psycopg.types.json import Jsonb
        request_id=identifier(request_id)
        with connection(self._dsn) as conn:
            p,lease=self._actor(conn,human,peer)
            grant,at=self._grant(conn,p,lease)
            if grant['contract_version']==DISCOVERED_PAGES:
                contract(DISCOVERED_PAGES,[destination_url],context_of(lease))
                if destination_url not in grant['destinations']:
                    conn.execute('''INSERT INTO gabriel_identity.browser_discovered_destinations
                        (organization_id,grant_id,destination_url,source_url,created_by) VALUES (%s,%s,%s,%s,%s)
                        ON CONFLICT DO NOTHING''',(p.organization_id,grant['id'],destination_url,lease['page_url'],p.user_id))
                    _audit(conn,'browser.readonly_destination_discovered',p,grant['id'])
            elif destination_url not in grant['destinations']: raise AccessDenied('navigation_destination_not_granted')
            if conn.execute("SELECT 1 FROM gabriel_identity.browser_observations WHERE organization_id=%s AND lease_id=%s AND state='prepared'",
                            (p.organization_id,lease['id'])).fetchone():
                raise AccessDenied('browser_capture_outcome_unresolved')
            old=conn.execute('SELECT * FROM gabriel_identity.browser_navigation_intents WHERE organization_id=%s AND grant_id=%s AND request_id=%s',
                (p.organization_id,grant['id'],request_id)).fetchone()
            if old:
                if old['requested_by']!=p.user_id or old['destination_url']!=destination_url: raise AccessDenied('navigation_request_conflict')
                committed=conn.execute('SELECT 1 FROM gabriel_identity.browser_navigation_commits WHERE organization_id=%s AND intent_id=%s',
                    (p.organization_id,old['id'])).fetchone()
                _audit(conn,'browser.navigation_intent_replayed',p,old['id'])
                return public_intent(old,bool(committed))
            available(task_record(conn,p.organization_id,lease['task_id']))
            if pending_navigation(conn,p.organization_id,lease['id']): raise AccessDenied('navigation_outcome_unresolved')
            if not lease['last_seen'] or not 0<=(at-lease['last_seen']).total_seconds()<=45:
                raise AccessDenied('browser_heartbeat_gap_repair_required')
            if destination_url==lease['page_url']: raise AccessDenied('navigation_already_at_destination')
            count=conn.execute('SELECT count(*) AS n FROM gabriel_identity.browser_navigation_intents WHERE organization_id=%s AND grant_id=%s',
                (p.organization_id,grant['id'])).fetchone()['n']
            if count>=grant['max_moves']: raise AccessDenied('navigation_move_limit')
            row=conn.execute('''INSERT INTO gabriel_identity.browser_navigation_intents
                (organization_id,id,grant_id,request_id,requested_by,sequence,source_context,destination_url,expires_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,LEAST(%s,%s+interval '30 seconds')) RETURNING *''',
                (p.organization_id,uuid4(),grant['id'],request_id,p.user_id,count+1,Jsonb(context_of(lease)),destination_url,grant['expires_at'],at)).fetchone()
            _audit(conn,'browser.navigation_prepared',p,row['id'])
            return public_intent(row)

    def complete_navigation(self,human,peer,intent_id,context):
        from psycopg.types.json import Jsonb
        intent_id=identifier(intent_id);context=approved_context(context)
        with connection(self._dsn) as conn:
            p,lease=self._actor(conn,human,peer)
            grant,at=self._grant(conn,p,lease)
            intent=conn.execute('SELECT * FROM gabriel_identity.browser_navigation_intents WHERE organization_id=%s AND grant_id=%s AND id=%s',
                (p.organization_id,grant['id'],intent_id)).fetchone()
            if not intent: raise AccessDenied('navigation_intent_not_accessible')
            expected=dict(intent['source_context'],page_url=intent['destination_url'],document_id=context['document_id'])
            if context!=expected: raise AccessDenied('navigation_result_scope_mismatch')
            old=conn.execute('SELECT * FROM gabriel_identity.browser_navigation_receipts WHERE organization_id=%s AND intent_id=%s',
                (p.organization_id,intent_id)).fetchone()
            if old:
                if old['context']!=context or old['context_digest']!=digest(context): raise AccessDenied('navigation_receipt_conflict')
                if not conn.execute('SELECT 1 FROM gabriel_identity.browser_navigation_commits WHERE organization_id=%s AND intent_id=%s',
                                    (p.organization_id,intent_id)).fetchone():
                    raise AccessDenied('navigation_receipt_not_committed')
                _audit(conn,'browser.navigation_receipt_replayed',p,intent_id)
                return dict(intent_id=str(intent_id),context=context,current=context==context_of(lease),replayed=True,source_verified=False)
            if intent['expires_at']<=at or intent['source_context']!=context_of(lease): raise AccessDenied('navigation_intent_not_current')
            conn.execute('''INSERT INTO gabriel_identity.browser_navigation_receipts
                (organization_id,intent_id,context,context_digest,completed_by) VALUES (%s,%s,%s,%s,%s)''',
                (p.organization_id,intent_id,Jsonb(context),digest(context),p.user_id))
            conn.execute('SELECT gabriel_identity.apply_browser_navigation(%s,%s)',(p.organization_id,intent_id))
            _audit(conn,'browser.navigation_completed',p,intent_id)
            return dict(intent_id=str(intent_id),context=context,current=True,replayed=False,source_verified=False)

    def stop_navigation(self,human,peer):
        with connection(self._dsn) as conn:
            p,lease=self._actor(conn,human,peer)
            # Withdrawing a contract must never prevent the operator from stopping.
            grant=conn.execute('SELECT * FROM gabriel_identity.browser_navigation_grants WHERE organization_id=%s AND lease_id=%s',
                (p.organization_id,lease['id'])).fetchone()
            if not grant: raise AccessDenied('navigation_grant_not_accessible')
            conn.execute('INSERT INTO gabriel_identity.browser_navigation_stops (organization_id,grant_id,stopped_by) VALUES (%s,%s,%s)',
                (p.organization_id,grant['id'],p.user_id))
            conn.execute("UPDATE gabriel_identity.browser_leases SET state='disconnected' WHERE organization_id=%s AND id=%s",(p.organization_id,lease['id']))
            _audit(conn,'browser.navigation_stopped',p,grant['id'])
            return dict(stopped=True)
