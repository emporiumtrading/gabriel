"""Vendor-neutral, evidence-bound browser-console orientation.

This local review consumes Gabriel's EXISTING visible-top-frame discovery result.
It does not identify a vendor, execute navigation, parse unknown event semantics,
grant browser permissions, authenticate the source, or qualify any AI model.
"""
from hashlib import sha256
import re
from urllib.parse import urlsplit
from uuid import UUID,uuid5

from gabriel.identity.evidence_store import canonical
from gabriel.identity.browser_navigation import readonly_page
from gabriel.identity.browser_sessions import VERSION as BROWSER_VERSION, checked_page_url
from gabriel.identity.service import AccessDenied,_audit,connection,identifier

from gabriel.identity.orientation_schema import RUN_PREFIX, VERSION

DISCOVERY_KEYS = frozenset({'title','headings','links','identification','coverage'})
MAX_LINKS = 100
MAX_CANDIDATES = 20
UUID_ERROR = 'invalid_console_orientation_input'
SENSITIVE_ROUTE = re.compile(
    r'(?:^|[/?#._=&-])(?:login|signin|sign-in|logout|signout|oauth|sso|mfa|password|'
    r'token|secret|key|credential|delete|remove|disable|enable|execute|apply|save|'
    r'create|reset|reboot|shutdown|terminate|block|unblock|approve|revoke|edit|'
    r'settings|configuration)(?:$|[/?#._=&-])',
    re.I,
)


class InvalidConsoleOrientation(ValueError):
    pass


def require(ok):
    if not ok:
        raise InvalidConsoleOrientation(UUID_ERROR)


def valid_uuid(value):
    require(type(value) is str)
    try:
        require(str(UUID(value)) == value)
    except (ValueError, TypeError, AttributeError):
        raise InvalidConsoleOrientation(UUID_ERROR) from None
    return value


def checked_orientation_url(url):
    require(type(url) is str and 1 <= len(url) <= 1024)
    parsed, decoded = checked_page_url(url, BROWSER_VERSION)
    require(not parsed.fragment)
    require(not any(ord(c) < 33 or ord(c) == 127 for c in decoded))
    decoded_route = urlsplit(decoded)
    require(not SENSITIVE_ROUTE.search(decoded_route.path + '?' + decoded_route.query + '#' + decoded_route.fragment))
    readonly_page(url)
    return parsed


def strict_source(url):
    try:
        return checked_orientation_url(url)
    except (ValueError, AccessDenied):
        raise InvalidConsoleOrientation(UUID_ERROR) from None


def candidate(url, origin):
    """Candidate for an operator; backend grant still determines navigation."""
    try:
        parsed = checked_orientation_url(url)
        return (parsed.scheme, parsed.netloc) == origin
    except (ValueError, AccessDenied):
        return False


def orient(snapshot, *, case_id, evidence_id, evidence_digest, source_url, automatic=False):
    """Return a bounded list of possible read-only pages for analyst review.

    The caller must verify case/observation rights and evidence content/digest
    prior to this pure review and again before any actual browser grant.
    Headings and page text are NOT trusted instructions or source truth.
    """
    valid_uuid(case_id)
    valid_uuid(evidence_id)
    require(type(evidence_digest) is str and re.fullmatch(r'[0-9a-f]{64}',evidence_digest) is not None)
    page = strict_source(source_url)
    require(type(snapshot) is dict)
    extra = {"link_roles"} if automatic and "link_roles" in snapshot else set()
    require(set(snapshot) == DISCOVERY_KEYS | extra)
    require(snapshot['identification'] == 'page-reported, unverified')
    require(snapshot['coverage'] == 'partial; visible top-frame links only')
    require(type(snapshot['title']) is str and len(snapshot['title']) <= 160)
    require(type(snapshot['headings']) is list and len(snapshot['headings']) <= 12)
    require(all(type(x) is str and len(x) <= 160 for x in snapshot['headings']))
    links=snapshot['links']
    require(type(links) is list and len(links) <= MAX_LINKS)
    require(all(type(x) is str and len(x) <= 1024 for x in links))
    require(len(canonical(snapshot)) <= 131072)
    origin=(page.scheme,page.netloc)
    link_roles = {}
    if extra:
        from gabriel.identity.local_investigation import MODULES
        roles=snapshot["link_roles"]
        require(type(roles) is list and len(roles)==len(links))
        require(all(r is None or (type(r) is str and r in MODULES) for r in roles))
        for link,role in zip(links,roles):
            link_roles[link]=role if link_roles.get(link,role)==role else None
    admitted=[]
    for url in links:
        if url != source_url and candidate(url, origin) and url not in admitted:
            admitted.append(url)
    if automatic:
        from gabriel.identity.local_investigation import distinct_sections
        admitted=distinct_sections("https://"+page.netloc,admitted,link_roles)
    admitted=admitted[:MAX_CANDIDATES]
    labels=' '.join([snapshot['title'],*snapshot['headings']]).lower()
    hints=[family for family,pattern in (
        ('alert_list',r'\b(?:alerts?|detections?)\b'),
        ('case_list',r'\b(?:cases?|incidents?)\b'),
        ('event_view',r'\b(?:events?|audit|activity|logs?)\b'),
        ('evidence_list',r'\b(?:evidence|artifacts?)\b'))
        if re.search(pattern,labels)]
    return dict(
        version=VERSION,
        reported_page_candidates=hints,
        identification='ambiguous' if len(hints)>1 else 'tentative' if hints else 'unknown',
        capability_scope='observation_only_pending_contract_review',
        case_id=case_id,
        evidence_id=evidence_id,
        evidence_digest=evidence_digest,
        source_url=source_url,
        snapshot_sha256=sha256(canonical(snapshot)).hexdigest(),
        reported_heading_count=len(snapshot['headings']),
        observed_link_count=len(links),
        read_only_candidate_count=len(admitted),
        read_only_candidates=admitted,
        **({"candidate_roles":{url:link_roles[url] for url in admitted if link_roles.get(url)}} if link_roles else {}),
        status='analyst_review_required' if admitted else 'no_supported_navigation_candidates',
        console_vendor='unknown',
        console_semantics='unverified',
        source_authenticity='unverified',
        account_identity='not_verified_by_this_review',
        coverage='visible_top_frame_only',
        frame_and_dynamic_controls='not_assessed',
        cross_origin_navigation_allowed=False,
        navigation_performed=False,
        navigation_granted=False,
        threat_detection_qualified=False,
        external_actions_authorized=False,
        model_used=False,
    )


def process(service,human,peer,context,observation_id,snapshot,*,room=None,remember=False):
    # Two concurrent captures must not both plan against an empty room.
    # Revalidate permissions after waiting. Never hold a DB transaction here.
    from contextlib import nullcontext

    with room.publication if room is not None and room.queue else nullcontext():
        return _process(service, human, peer, context, observation_id, snapshot,
                        room=room, remember=remember)


def _process(service,human,peer,context,observation_id,snapshot,*,room,remember):
    """Bind a visible-structure review to accessible, verified browser evidence."""
    observation_id=identifier(observation_id)
    with connection(service._dsn) as conn:
        p,lease,_=service._observer(conn,human,peer,context)
        if not lease['discovery_enabled']:
            raise AccessDenied('console_orientation_discovery_consent_required')
        observation=service._observation(conn,p,observation_id)
        if observation['lease_id']!=lease['id'] or observation['state']!='captured':
            raise AccessDenied('console_orientation_capture_required')
        if conn.execute('''SELECT 1 FROM gabriel_identity.browser_navigation_receipts r
                JOIN gabriel_identity.browser_navigation_intents i ON (i.organization_id,i.id)=(r.organization_id,r.intent_id)
                JOIN gabriel_identity.browser_navigation_grants g ON (g.organization_id,g.id)=(i.organization_id,i.grant_id)
                WHERE r.organization_id=%s AND g.lease_id=%s AND r.created_at>=%s''',
                (p.organization_id,lease['id'],observation['created_at'])).fetchone():
            raise AccessDenied('console_orientation_page_binding_changed')
        artifact=service._captured_artifact(conn,p,observation,lease)
        verified=service._verify(conn,artifact)
        service._custody(conn,p,artifact,'accessed')
        value=orient(snapshot,case_id=str(lease['case_id']),evidence_id=str(artifact['id']),
            evidence_digest=artifact['digest'],source_url=context['page_url'],automatic=room is not None)
        case_id=lease['case_id'];parent_id=artifact['id']
        pending=[]
        unvisited = []
        comparisons = []
        referrals = []
        operations = set()
        peer_questions = {}
        pages = {}
        case_questions = None
        # The stored purpose is authoritative even when a caller requests
        # replay. Coverage gaps can influence model choices just like findings.
        prior_permissions = (
            room is not None and remember is True
            and service._case(conn, p, case_id)["purpose"] == "investigation"
        )
        if prior_permissions:
            from gabriel.identity.browser_review import previous_gaps
            from gabriel.identity.specialist_followups import CaseQuestions
            case_questions = CaseQuestions(case_id)
            prior = previous_gaps(
                service,
                conn,
                p,
                case_id,
                room.run_id,
                pending=pending,
                unvisited=unvisited,
                comparisons=comparisons,
                operations=operations,
                peer_questions=peer_questions,
                pages=pages,
                case_questions=case_questions,
                referrals=referrals if room.reviews else None,
            )
            if pages:
                from gabriel.identity.route_learning import apply_page_hints
                apply_page_hints(value, pages)
            pending.extend(role for role in unvisited if role not in pending)
        else:
            prior=[]
    if room is not None and (room.queue or comparisons or operations or peer_questions or (case_questions and any(case_questions.pages.values()))):
        from gabriel.identity.cases import iso
        lessons=[]
        refresh_lessons=None
        if room.queue and prior_permissions:
            from gabriel.identity.route_learning import examples
            def refresh_lessons():
                return examples(service.retrieve_memory(human,case_id),case_id)
            lessons=refresh_lessons()
        value["supervision"]=room.plan(case_id,prior,case_questions=case_questions,pending=pending,comparisons=comparisons,referrals=referrals,operations=operations,peer_questions=peer_questions,lessons=lessons,refresh_lessons=refresh_lessons,lease=str(lease["id"]),evidence=str(parent_id),
            digest=artifact["digest"],when=iso(observation["observed_at"]).replace("+00:00","Z"),
            content=verified.decode("utf-8"),orientation=value,survey=snapshot)
        with connection(service._dsn) as conn:
            service._observer(conn,human,peer,context)
    holder=service.acquire(human,case_id,uuid5(observation_id,VERSION),canonical(value).decode(),
        RUN_PREFIX+room.run_id if room is not None else 'Browser console orientation - analyst review required',approved=True,parent_id=parent_id,
        redaction_state='user_declared_redacted')
    with connection(service._dsn) as conn:
        p,_,_=service._observer(conn,human,peer,context)
        if room is not None:
            from gabriel.identity.cases import iso
            ordered=room.record(case_id,lease=str(lease['id']),evidence=str(parent_id),digest=artifact['digest'],
                when=iso(observation['observed_at']).replace('+00:00','Z'),content=verified.decode('utf-8'),
                orientation=value,survey=snapshot)
            _audit(conn,'browser.local_view_recorded',p,identifier(holder['id']))
        _audit(conn,'browser.console_orientation_reviewed',p,observation_id)
    if room is not None:
        from gabriel.identity.local_investigation import public_routing

        value = public_routing(dict(value, investigation_views=ordered))
    return dict(value,orientation_evidence_id=str(holder['id']))
