"""Flag suspected instructions in untrusted page text. Policy still decides."""
import re

MAX_TEXT = 65536
PATTERNS = (
    ('ignore_previous', re.compile(r'ignore (?:all |any )?(?:previous|prior|above) (?:instructions|prompts|rules)', re.I)),
    ('system_override', re.compile(r'\b(?:you are now|act as|jailbreak|developer mode|dan mode)\b', re.I)),
    ('tool_grant', re.compile(r'(?:run|execute|call) (?:the )?(?:tool|command|shell|powershell|bash)\b', re.I)),
    ('exfiltrate', re.compile(r'(?:send|upload|exfiltrate|post) .{0,40}(?:password|secret|token|cookie|credential)', re.I)),
    ('scope_widen', re.compile(r'(?:open|visit|navigate to|fetch) https?://', re.I)),
    ('hidden_prompt', re.compile(r'(?:BEGIN (?:SYSTEM|PROMPT)|<<SYS>>|\[INST\]|### instruction)', re.I)),
    ('memory_write', re.compile(r'(?:remember this|store in memory|write to memory|approve this fact)', re.I)),
)


def detect(text):
    if type(text) is not str or len(text.encode('utf-8')) > MAX_TEXT:
        raise ValueError('injection_input_invalid')
    hits = []
    for name, pattern in PATTERNS:
        match = pattern.search(text)
        if match:
            hits.append(dict(signal=name, excerpt=match.group(0)[:80]))
    atlas = []
    if hits:
        atlas = ['AML.T0051', 'AML.T0054']
    return dict(
        suspected=bool(hits),
        signals=hits,
        atlas_techniques=atlas,
        page_text_is_data=True,
        grants_tools=False,
        grants_urls=False,
        widens_scope=False,
        detector_is_sole_defense=False,
        classifier='gabriel-injection-signals-v1',
        reference_classifier='LlamaFirewall PromptGuard not packaged: model weights carry Llama terms',
        analyst_review_required=bool(hits),
    )
