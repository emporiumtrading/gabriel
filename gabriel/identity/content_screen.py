"""Screen captured text for secrets and PII. Detection is best effort.

The existing fail-closed secret filter remains the last check. This module
redacts additional PII before storage or model input; it never claims complete
coverage and never sends text off the install.
"""
import re

EMAIL = re.compile(r'\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', re.I)
# Require separators so bare 10-digit identifiers and timestamps stay intact.
# Horizontal space only: a newline must not join two numeric fields.
PHONE = re.compile(
    r'(?<!\d)(?:\+?\d{1,3}[-. ]?)?(?:\(?\d{3}\)?[-. ])\d{3}[-. ]\d{4}(?!\d)')
SSN = re.compile(r'\b\d{3}-\d{2}-\d{4}\b')
CARD = re.compile(r'\b(?:\d[ -]*?){13,19}\b')
IPV4 = re.compile(r'\b(?:(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\.){3}(?:25[0-5]|2[0-4]\d|[01]?\d\d?)\b')
SECRET = re.compile(
    r'''\b(?:authorization|set-cookie|cookie|password|passwd|otp|access_token|refresh_token|api_key|api-key|client_secret|secret_access_key)["']?\s*[:=]\s*\S+''',
    re.I)
MAX_TEXT = 65536


def _luhn(digits):
    total = 0
    reverse = digits[::-1]
    for index, char in enumerate(reverse):
        value = ord(char) - 48
        if index % 2 == 1:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def screen(text):
    if type(text) is not str or not 1 <= len(text.encode('utf-8')) <= MAX_TEXT:
        raise ValueError('screen_input_invalid')
    findings = []
    spans = []

    def collect(pattern, label, validator=None):
        for match in pattern.finditer(text):
            value = match.group(0)
            if validator and not validator(value):
                continue
            start, end = match.start(), match.end()
            if any(not (end <= other_start or start >= other_end) for other_start, other_end, _ in spans):
                continue
            findings.append(dict(kind=label, start=start, length=end - start))
            spans.append((start, end, label))

    collect(EMAIL, 'EMAIL')
    collect(SSN, 'SSN')
    collect(PHONE, 'PHONE')
    collect(CARD, 'CARD', lambda value: _luhn(re.sub(r'\D', '', value)) and 13 <= len(re.sub(r'\D', '', value)) <= 19)
    collect(IPV4, 'IP')
    spans.sort()
    pieces = []
    last = 0
    for start, end, label in spans:
        pieces.append(text[last:start])
        pieces.append('[' + label + ']')
        last = end
    pieces.append(text[last:])
    redacted = ''.join(pieces)
    secret_hit = bool(SECRET.search(text))
    return dict(
        redacted_text=redacted,
        findings=findings[:64],
        finding_count=len(findings),
        secret_filter_hit=secret_hit,
        engine='gabriel-pii-screen-v1',
        reference_engine='data-privacy-stack/presidio',
        complete_detection=False,
        fail_closed_secret_filter_required=True,
    )
