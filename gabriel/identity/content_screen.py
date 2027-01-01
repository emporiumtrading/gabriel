"""Screen captured text for secrets and PII. Detection is best effort.

The existing fail-closed secret filter remains the last check. This module
redacts additional PII before storage or model input; it never claims complete
coverage and never sends text off the install.
"""
import re

EMAIL = re.compile(r'\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', re.I)
PHONE = re.compile(r'\b(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?)\d{3}[-.\s]?\d{4}\b')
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
    redacted = text

    def replace(pattern, label, source, validator=None):
        nonlocal redacted
        pieces = []
        last = 0
        for match in pattern.finditer(source):
            value = match.group(0)
            if validator and not validator(value):
                continue
            findings.append(dict(kind=label, start=match.start(), length=len(value)))
            pieces.append(source[last:match.start()])
            pieces.append('[' + label + ']')
            last = match.end()
        pieces.append(source[last:])
        redacted = ''.join(pieces)
        return redacted

    redacted = replace(EMAIL, 'EMAIL', redacted)
    redacted = replace(SSN, 'SSN', redacted)
    redacted = replace(PHONE, 'PHONE', redacted)
    redacted = replace(CARD, 'CARD', redacted, lambda value: _luhn(re.sub(r'\D', '', value)) and 13 <= len(re.sub(r'\D', '', value)) <= 19)
    redacted = replace(IPV4, 'IP', redacted)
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
