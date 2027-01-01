"""Reviewed candidate knowledge that never grants tools or deploys detections."""

SPLUNK_STORIES = (
    dict(id='splunk-auth-failures', title='Repeated authentication failures',
         attack=['T1110'], narrative='Review repeated failures as a hunt idea, not a verdict.',
         queries_imported=False),
    dict(id='splunk-shadow-copy', title='Shadow copy deletion',
         attack=['T1490'], narrative='Treat shadow-copy deletion reports as hypotheses.',
         queries_imported=False),
)
HUNT_RECORDS = (
    dict(id='lock-auth-failures', stage='learn_observe_check_keep',
         summary='Generated hunt record for repeated authentication failures.',
         external_research=False),
)
DEFENSIVE_SKILL_CANDIDATES = (
    dict(id='review-prompt-injection', source='defensive-skill-candidate',
         grants_tools=False, rewritten_to_gabriel_contract=True),
)


def splunk_stories():
    return dict(source='splunk/security_content', stories=list(SPLUNK_STORIES),
                queries_imported=False, attack_mappings_are_vocabulary=True)


def hunt_memory_records():
    return dict(source='OTRF/ThreatHunter-Playbook', records=list(HUNT_RECORDS),
                admitted_automatically=False, analyst_review_required=True)


def defensive_skills():
    return dict(source='mukul975/Anthropic-Cybersecurity-Skills',
                candidates=list(DEFENSIVE_SKILL_CANDIDATES),
                offensive_skills_excluded=True, skill_text_grants_tools=False)


def attack_flow_export(timeline):
    if type(timeline) is not list or len(timeline) > 32:
        raise ValueError('attack_flow_limit')
    return dict(
        format='gabriel-attack-flow-export-v1',
        reference='center-for-threat-informed-defense/attack-flow',
        steps=[dict(summary=str(item)[:160]) for item in timeline],
        analyst_narrative=True,
        evidence=False,
    )


def admit_mcp_or_skill(manifest):
    if type(manifest) is not dict:
        raise ValueError('manifest_invalid')
    text = ' '.join(str(v) for v in manifest.values()).lower()
    risky = any(term in text for term in (
        'metasploit', 'nmap', 'nuclei', 'playwright', 'browser-use', 'exploit', 'write file'))
    readonly = manifest.get('readOnlyHint') is True
    return dict(
        admitted=readonly and not risky,
        read_only_required=True,
        offensive_or_browser_control=risky,
        scanner='gabriel-agent-scan-style-v1',
        reference='snyk/agent-scan',
        runtime_network=False,
    )
