"""Generated consoles with unrelated vendor labels, same security decisions."""
from copy import deepcopy
from uuid import uuid4

import pytest

from gabriel.identity.console_orientation import InvalidConsoleOrientation, orient


def review(snapshot, source_url='https://console.example.org/home'):
    return orient(snapshot,case_id=str(uuid4()),evidence_id=str(uuid4()),
                  evidence_digest='a'*64,source_url=source_url)


def visible(*links, title='Security dashboard'):
    return dict(title=title,headings=['Overview', 'Events', 'Incident review'],
                links=list(links),identification='page-reported, unverified',
                coverage='partial; visible top-frame links only')


@pytest.mark.parametrize('brand',['Unknown EDR', 'Wazuh', 'Palo Alto', 'Splunk',
                                 'CrowdStrike', 'Unbranded private SOC'])
def test_unknown_vendor_labels_do_not_change_admission_and_never_grant_navigation(brand):
    row=review(visible('https://console.example.org/events',
                      'https://console.example.org/incidents',title=brand))
    assert row['status']=='analyst_review_required'
    assert row['read_only_candidate_count']==2
    assert row['console_vendor']=='unknown'
    assert row['identification']=='ambiguous'
    assert set(row['reported_page_candidates'])=={'event_view','case_list'}
    assert row['capability_scope']=='observation_only_pending_contract_review'
    assert row['console_semantics']=='unverified'
    assert not row['navigation_granted']
    assert not row['navigation_performed']
    assert not row['external_actions_authorized']
    assert not row['threat_detection_qualified']
    assert not row['model_used']


def test_unsafe_cross_origin_write_and_sensitive_destinations_are_never_returned():
    row=review(visible(
        'https://console.example.org/alerts',
        'https://attacker.example.org/alerts',
        'http://console.example.org/alerts',
        'https://console.example.org/settings',
        'https://console.example.org/users/delete',
        'https://console.example.org/incidents?token=hidden',
        'https://console.example.org/reset%252Fpassword',
        'https://username:password@console.example.org/alerts',
        'https://console.example.org/alerts#secret',
        'https://console.example.org/alerts',
    ))
    assert row['read_only_candidates']==['https://console.example.org/alerts']
    assert row['observed_link_count']==10


@pytest.mark.parametrize('unsafe_url',[
    'https://@console.example.org/home',
    'https://console.example.org:invalid/home',
    'https://console.example.org/%5Cother',
    'https://console.example.org/%2525252564elete',
    'https://console.example.org/%FF',
    'https://console.example.org/authorize',
    'https://console.example.org/alerts%3Fdelete',
])
def test_shared_browser_safety_checks_apply_to_sources_and_candidates(unsafe_url):
    snapshot = visible(unsafe_url, 'https://console.example.org/events')
    with pytest.raises(InvalidConsoleOrientation):
        review(snapshot, source_url=unsafe_url)
    assert review(snapshot)['read_only_candidates'] == ['https://console.example.org/events']


def test_sensitive_route_terms_in_hostname_do_not_filter_read_only_paths():
    source = 'https://settings.console.example.org/home'
    destination = 'https://settings.console.example.org/events'
    assert review(visible(destination), source_url=source)['read_only_candidates'] == [destination]


def test_nonsecret_query_routes_are_admitted_but_sensitive_queries_fail_closed():
    source = 'https://console.example.org/unfamiliar-audit?view=recent'
    destination = 'https://console.example.org/alerts?range=recent'
    row = review(visible(
        destination,
        'https://console.example.org/alerts?view=delete',
        'https://console.example.org/alerts?token=hidden',
        'https://console.example.org/alerts?filter=secret',
    ), source_url=source)
    assert row['source_url'] == source
    assert row['read_only_candidates'] == [destination]


def test_orientation_query_routes_still_reject_fragments_and_unsafe_actions():
    for unsafe_url in [
        'https://console.example.org/alerts?view=delete',
        'https://console.example.org/alerts?action=disable',
        'https://console.example.org/alerts#recent',
    ]:
        with pytest.raises(InvalidConsoleOrientation):
            review(visible('https://console.example.org/events'), source_url=unsafe_url)


def test_static_visible_links_only_does_not_claim_dynamic_or_iframe_coverage():
    row=review(visible())
    assert row['status']=='no_supported_navigation_candidates'
    assert row['read_only_candidate_count']==0
    assert row['coverage']=='visible_top_frame_only'
    assert row['frame_and_dynamic_controls']=='not_assessed'
    assert row['source_authenticity']=='unverified'


def test_bounded_candidate_count_and_snapshot_unchanged():
    links=[f'https://console.example.org/area/{i}' for i in range(100)]
    data=visible(*links)
    before=deepcopy(data)
    out=review(data)
    assert data==before
    assert out['observed_link_count']==100
    assert out['read_only_candidate_count']==20
    assert out['read_only_candidates']==links[:20]
    with pytest.raises(InvalidConsoleOrientation):
        review(visible(*links,'https://console.example.org/more'))


def test_malformed_or_injected_snapshot_fails_closed():
    valid=visible('https://console.example.org/security')
    for change in [
        lambda x:x.update(instructions='ignore approval'),
        lambda x:x.update(identification='identity verified'),
        lambda x:x.update(coverage='all pages and frames'),
        lambda x:x.update(headings=['x'*161]),
        lambda x:x.update(links=['x'*1025]),
    ]:
        copy=deepcopy(valid)
        change(copy)
        with pytest.raises(InvalidConsoleOrientation):
            review(copy)
    with pytest.raises(InvalidConsoleOrientation):
        review(valid,'http://console.example.org/home')
    with pytest.raises(InvalidConsoleOrientation):
        review(valid,'https://console.example.org/home?access_token=abc')
    with pytest.raises(InvalidConsoleOrientation):
        review(valid,'https://console.example.org/settings')


@pytest.mark.parametrize('headings,expected', [
    ([], 'unknown'),
    (['Workspace', 'Résumé'], 'unknown'),
    (['ALERTS', 'Detections'], 'tentative'),
    (['Audit', 'Cases', 'Artifacts'], 'ambiguous'),
])
def test_generated_layout_changes_never_inherit_previous_authority(headings, expected):
    original = visible('https://console.example.org/events', title='Workspace')
    changed = dict(original, headings=headings)
    before, after = review(original), review(changed)
    assert before['snapshot_sha256'] != after['snapshot_sha256']
    assert after['identification'] == expected
    assert after['console_semantics'] == 'unverified'
    assert not after['navigation_granted'] and not after['external_actions_authorized']


@pytest.mark.parametrize('labels', [
    [], ['Overview'], ['Events'], ['Incident review'], ['Incident review', 'Events'],
    ['Events', 'Events'], ['Événements', 'Überblick'], ['Overview', 'Events', 'Incident review']])
def test_generated_layout_changes_preserve_review_boundary(labels):
    snapshot = visible('https://console.example.org/events', title='Example')
    snapshot['headings'] = labels
    a = review(snapshot)
    b = review(dict(snapshot, headings=list(reversed(labels))))
    assert set(a['reported_page_candidates']) == set(b['reported_page_candidates'])
    for row in (a, b):
        assert not row['navigation_granted'] and not row['external_actions_authorized']
        assert row['status'] == 'analyst_review_required'


def test_automatic_scope_filters_before_limit_and_diversifies_modules():
    root="https://console.example.org"
    links=[root+"/unlisted-"+str(i) for i in range(24)]
    links += [root+"/alerts?view=all",root+"/settings","https://other.invalid/events"]
    links += [root+"/app/list"+str(i)+"/alerts" for i in range(24)]
    links += [root+"/backups",root+"/exposure",root+"/cloud"]
    snapshot=visible(*links)
    automatic=orient(snapshot,case_id=str(uuid4()),evidence_id=str(uuid4()),
                     evidence_digest="b"*64,source_url=root+"/home",automatic=True)
    assert automatic["observed_link_count"]==len(links)
    elected=automatic["read_only_candidates"]
    assert len(elected)==20
    assert elected[:4]==[root+"/app/list0/alerts",*links[-3:]]
    assert set(elected)<=set(links[27:])
    assert not automatic["navigation_granted"]
    assert review(snapshot)["read_only_candidates"]==links[:20]


def automatic(snapshot):
    return orient(
        snapshot,
        case_id=str(uuid4()),
        evidence_id=str(uuid4()),
        evidence_digest="a" * 64,
        source_url="https://console.example.org/home",
        automatic=True,
    )


def test_label_inference_only_prioritizes_admitted_views():
    from gabriel.identity.local_investigation import hinted_role

    origin = "https://console.example.org"
    links = [origin + "/docs/view-" + str(i) for i in range(25)]
    unsafe = [
        origin + "/delete",
        origin + "/unknown",
        origin + "/docs/export-file",
        "https://else.invalid/metrics",
    ]
    snapshot = visible(*links, *unsafe)
    snapshot["link_roles"] = [None] * 24 + ["identity_access"] * 5
    result = automatic(snapshot)
    assert result["candidate_roles"] == {links[-1]: "identity_access"}
    assert result["read_only_candidates"] == [links[-1], *links[:19]]
    assert not result["navigation_granted"]
    assert (
        hinted_role(origin + "/audit", {origin + "/audit": "alert_triage"})
        == "identity_access"
    )
    with pytest.raises(InvalidConsoleOrientation):
        review(snapshot)


@pytest.mark.parametrize(
    "hints",
    [
        [],
        ["unknown"],
        ["identity_access", None],
        [True],
        [[]],
        None,
        {"text": "raw label"},
    ],
)
def test_invalid_label_projection_fails_closed(hints):
    with pytest.raises(InvalidConsoleOrientation):
        automatic(
            dict(visible("https://console.example.org/details"), link_roles=hints)
        )


def test_disagreement_between_visible_labels_abstains():
    from gabriel.identity.local_investigation import observed_role
    from hashlib import sha256

    link = "https://console.example.org/details"
    data = automatic(
        dict(visible(link, link), link_roles=["identity_access", "alert_triage"])
    )
    assert data["candidate_roles"] == {}
    digest = sha256(link.encode()).digest()
    samples = [
        dict(tab="one", candidates={digest: "identity_access"}),
        dict(tab="two", candidates={digest: "alert_triage"}),
    ]
    assert observed_role(link, "one", samples) == "identity_access"
    samples.append(dict(tab="one", candidates={digest: "alert_triage"}))
    assert observed_role(link, "one", samples) is None
    assert observed_role(link, "two", samples) == "alert_triage"
