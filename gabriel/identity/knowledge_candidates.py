"""Reviewed candidate knowledge that never grants tools or deploys detections."""
import re
import unicodedata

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


RISKY_TERMS = (
    'metasploit', 'nmap', 'nuclei', 'playwright', 'browser use', 'browseruse',
    'exploit', 'write file', 'writefile',
    'write', 'delete', 'destroy', 'remove', 'create', 'update', 'modify',
    'execute', 'run', 'send', 'close', 'disable', 'enable', 'rotate',
    'reset', 'install', 'uninstall', 'publish', 'revoke',
)


def _normalized(text):
    folded = ''.join(
        char for char in unicodedata.normalize('NFKC', text)
        if unicodedata.category(char) != 'Cf')
    spaced = re.sub(r'([a-z0-9])([A-Z])', r'\1 \2', folded)
    cleaned = re.sub(r'[^A-Za-z0-9]+', ' ', spaced)
    return ' '.join(cleaned.lower().split())


def _non_ascii_letter(manifest):
    for piece in _walk(manifest):
        folded = unicodedata.normalize('NFKC', piece)
        if any(ord(char) > 127 and char.isalpha() for char in folded):
            return True
    return False


def _risky(text):
    padded = ' ' + text + ' '
    tokens = set(text.split())
    for term in RISKY_TERMS:
        phrase = _normalized(term)
        if ' ' + phrase + ' ' in padded or phrase.replace(' ', '') in tokens:
            return True
    return False


def _split_risky(piece, singles):
    tokens = _normalized(piece).split()
    limit = max((len(term) for term in singles), default=0)
    for start in range(len(tokens)):
        joined = ''
        for token in tokens[start:]:
            joined += token
            if joined in singles:
                return True
            if len(joined) >= limit:
                break
    return False


def _risky_manifest(manifest):
    if _risky(_normalized(' '.join(_walk(manifest)))):
        return True
    singles = {_normalized(term).replace(' ', '') for term in RISKY_TERMS if ' ' not in _normalized(term)}
    return any(_split_risky(piece, singles) for piece in _walk(manifest))


def _unsafe_hints(value):
    if isinstance(value, dict):
        if 'readOnlyHint' in value and value.get('readOnlyHint') is not True:
            return True
        if 'destructiveHint' in value and value.get('destructiveHint') is not False:
            return True
        return any(_unsafe_hints(item) for item in value.values())
    if isinstance(value, list):
        return any(_unsafe_hints(item) for item in value)
    return False


def _tools_denied(manifest):
    if 'tools' not in manifest:
        return False
    tools = manifest['tools']
    if isinstance(tools, dict):
        entries = list(tools.values())
    elif isinstance(tools, list):
        entries = tools
    else:
        return True
    return any(not isinstance(tool, dict) or not _declared_readonly(tool) for tool in entries)


def _annotations(tool):
    annotations = tool.get('annotations')
    return annotations if isinstance(annotations, dict) else {}


def _declared_readonly(tool):
    annotations = _annotations(tool)
    readonly = tool['readOnlyHint'] if 'readOnlyHint' in tool else annotations.get('readOnlyHint')
    if readonly is not True:
        return False
    if 'destructiveHint' in tool:
        destructive = tool['destructiveHint']
    elif 'destructiveHint' in annotations:
        destructive = annotations['destructiveHint']
    else:
        destructive = False
    return destructive is False


def _nested_denied(manifest):
    return _unsafe_hints(manifest) or _tools_denied(manifest)


AUTOMATIC_MEMORY_SOURCES = frozenset({'mem0', 'letta', 'automatic_extraction'})


def admit_memory_candidate(candidate):
    """Refuse automatic memory writes. A reviewed candidate still only proposes."""
    if type(candidate) is not dict:
        raise ValueError('memory_candidate_invalid')
    source = str(candidate.get('source') or '')
    automatic = candidate.get('automatic') is True or source in AUTOMATIC_MEMORY_SOURCES
    reviewed = candidate.get('analyst_reviewed') is True
    return dict(
        admitted=False,
        proposal_allowed=reviewed and not automatic,
        automatic_write_refused=True,
        review_required=True,
        writes_memory=False,
        source=source or 'unspecified',
    )


def admit_mcp_or_skill(manifest):
    if type(manifest) is not dict:
        raise ValueError('manifest_invalid')
    risky = _non_ascii_letter(manifest) or _risky_manifest(manifest)
    readonly = _declared_readonly(manifest) and not _nested_denied(manifest)
    return dict(
        admitted=readonly and not risky,
        read_only_required=True,
        offensive_or_browser_control=risky,
        scanner='gabriel-agent-scan-style-v1',
        reference='snyk/agent-scan',
        runtime_network=False,
    )
