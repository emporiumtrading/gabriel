"""Reviewed candidate knowledge that never grants tools or deploys detections."""
import re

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


def _walk(value):
    if isinstance(value, dict):
        for key, item in value.items():
            yield str(key)
            yield from _walk(item)
    elif isinstance(value, list):
        for item in value:
            yield from _walk(item)
    else:
        yield str(value)


def _normalized(text):
    spaced = re.sub(r'([a-z0-9])([A-Z])', r'\1 \2', text)
    folded = re.sub(r'[^a-z0-9]+', ' ', spaced.lower())
    return ' '.join(folded.split())


def _hint(manifest, name):
    if not isinstance(manifest, dict):
        return False
    if manifest.get(name) is True:
        return True
    annotations = manifest.get('annotations')
    return isinstance(annotations, dict) and annotations.get(name) is True


def _nested_denied(value):
    if isinstance(value, dict):
        if value.get('readOnlyHint') is False or value.get('destructiveHint') is True:
            return True
        annotations = value.get('annotations')
        if isinstance(annotations, dict) and (
                annotations.get('readOnlyHint') is False or annotations.get('destructiveHint') is True):
            return True
        return any(_nested_denied(item) for item in value.values())
    if isinstance(value, list):
        return any(_nested_denied(item) for item in value)
    return False


def admit_mcp_or_skill(manifest):
    if type(manifest) is not dict:
        raise ValueError('manifest_invalid')
    text = _normalized(' '.join(_walk(manifest)))
    compact = text.replace(' ', '')
    risky = any(
        _normalized(term) in text or _normalized(term).replace(' ', '') in compact
        for term in ('metasploit', 'nmap', 'nuclei', 'playwright', 'browser-use', 'exploit', 'write file'))
    readonly = (
        _hint(manifest, 'readOnlyHint')
        and not _hint(manifest, 'destructiveHint')
        and not _nested_denied(manifest))
    return dict(
        admitted=readonly and not risky,
        read_only_required=True,
        offensive_or_browser_control=risky,
        scanner='gabriel-agent-scan-style-v1',
        reference='snyk/agent-scan',
        runtime_network=False,
    )
