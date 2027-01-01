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
    folded = unicodedata.normalize('NFKC', text)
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


def _is_tool(value):
    return isinstance(value, dict) and (
        isinstance(value.get('annotations'), dict)
        or 'readOnlyHint' in value or 'destructiveHint' in value
        or ('name' in value and ('description' in value or 'inputSchema' in value)))


def _nested_denied(value, root=True, tool_entry=False):
    if isinstance(value, dict):
        if not root and (tool_entry or _is_tool(value)) and not _declared_readonly(value):
            return True
        for key, item in value.items():
            child_tools = key == 'tools'
            if isinstance(item, dict) and child_tools:
                if any(isinstance(tool, dict) and not _declared_readonly(tool) for tool in item.values()):
                    return True
                if _nested_denied(item, False):
                    return True
            elif isinstance(item, list) and child_tools:
                if any(isinstance(tool, dict) and not _declared_readonly(tool) for tool in item):
                    return True
                if _nested_denied(item, False):
                    return True
            elif _nested_denied(item, False):
                return True
        return False
    if isinstance(value, list):
        return any(_nested_denied(item, False) for item in value)
    return False


def admit_mcp_or_skill(manifest):
    if type(manifest) is not dict:
        raise ValueError('manifest_invalid')
    text = _normalized(' '.join(_walk(manifest)))
    risky = _non_ascii_letter(manifest) or _risky(text)
    readonly = _declared_readonly(manifest) and not _nested_denied(manifest)
    return dict(
        admitted=readonly and not risky,
        read_only_required=True,
        offensive_or_browser_control=risky,
        scanner='gabriel-agent-scan-style-v1',
        reference='snyk/agent-scan',
        runtime_network=False,
    )
