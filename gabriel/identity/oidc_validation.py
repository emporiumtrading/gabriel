"""Fail-closed validation of an OIDC ID token before local identity mapping.

This module validates a token against a preconfigured issuer, client, JWKS and
MFA policy. It does not discover arbitrary issuers, start an OAuth flow, map
roles from provider claims, or create a Gabriel session.
"""
import base64
import binascii
import hmac
import json
import re
import time
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


class OIDCAuthenticationDenied(Exception):
    """Public callers should report one generic federation failure."""


_B64URL = re.compile(r'^[A-Za-z0-9_-]+$')
_MAX_TOKEN_BYTES = 16_384
_MAX_JWKS_KEYS = 64
_MAX_RSA_BITS = 8_192


def _deny():
    raise OIDCAuthenticationDenied('federated_identity_denied') from None


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _deny()
        result[key] = value
    return result


def _decode_segment(segment):
    if not isinstance(segment, str) or not _B64URL.fullmatch(segment):
        _deny()
    try:
        return base64.urlsafe_b64decode(segment + '=' * (-len(segment) % 4))
    except (ValueError, binascii.Error):
        _deny()


def _json_object(segment):
    try:
        value = json.loads(_decode_segment(segment), object_pairs_hook=_object)
    except (UnicodeError, ValueError, TypeError, RecursionError):
        _deny()
    if not isinstance(value, dict):
        _deny()
    return value


def _integer(value):
    return type(value) is int


def _configured_set(values):
    if not isinstance(values, (set, frozenset, tuple, list)):
        _deny()
    normalized = set()
    for value in values:
        if not isinstance(value, str) or not 1 <= len(value) <= 256:
            _deny()
        normalized.add(value)
    return normalized


def _public_key(jwks, kid):
    if isinstance(jwks, dict):
        if set(jwks) != {'keys'}:
            _deny()
        jwks = jwks['keys']
    if not isinstance(jwks, (list, tuple)) or not 1 <= len(jwks) <= _MAX_JWKS_KEYS:
        _deny()
    matches = []
    for key in jwks:
        if not isinstance(key, dict):
            _deny()
        if key.get('kid') == kid:
            matches.append(key)
    if len(matches) != 1:
        _deny()
    key = matches[0]
    if (key.get('kty') != 'RSA' or key.get('use', 'sig') != 'sig'
            or key.get('alg', 'RS256') != 'RS256'
            or ('key_ops' in key and key['key_ops'] != ['verify'])
            or any(name in key for name in ('d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'))):
        _deny()
    encoded_modulus, encoded_exponent = key.get('n'), key.get('e')
    if (not isinstance(encoded_modulus, str) or len(encoded_modulus) > 1400
            or not isinstance(encoded_exponent, str) or len(encoded_exponent) > 16):
        _deny()
    modulus = int.from_bytes(_decode_segment(encoded_modulus), 'big')
    exponent = int.from_bytes(_decode_segment(encoded_exponent), 'big')
    if not 2048 <= modulus.bit_length() <= _MAX_RSA_BITS or exponent != 65_537:
        _deny()
    try:
        return rsa.RSAPublicNumbers(exponent, modulus).public_key()
    except ValueError:
        _deny()


def validate_oidc_id_token(token, jwks, *, issuer, client_id, nonce,
                           allowed_mfa_amr=(), allowed_mfa_acr=(), now=None,
                           clock_skew_seconds=60, max_auth_age_seconds=600):
    """Validate an RS256 OIDC ID token and return a minimized identity claim set.

    MFA is accepted only when a configured AMR or ACR value matches exactly and
    the authentication time is recent. The result intentionally contains no
    email, group or role claims; callers must map (issuer, subject) to an
    already provisioned organization membership.
    """
    if (not isinstance(token, str) or not 1 <= len(token.encode('utf-8', 'ignore')) <= _MAX_TOKEN_BYTES
            or not isinstance(issuer, str) or len(issuer) > 2048
            or not isinstance(client_id, str) or not 1 <= len(client_id) <= 512
            or not isinstance(nonce, str) or not 16 <= len(nonce) <= 512 or not nonce.isascii()
            or type(clock_skew_seconds) is not int or not 0 <= clock_skew_seconds <= 300
            or type(max_auth_age_seconds) is not int or not 1 <= max_auth_age_seconds <= 3600):
        _deny()
    try:
        issuer_parts = urlsplit(issuer)
        if (issuer_parts.scheme != 'https' or not issuer_parts.hostname or issuer_parts.username
                or issuer_parts.password or issuer_parts.query or issuer_parts.fragment):
            _deny()
    except ValueError:
        _deny()
    allowed_amr = _configured_set(allowed_mfa_amr)
    allowed_acr = _configured_set(allowed_mfa_acr)
    if not allowed_amr and not allowed_acr:
        _deny()
    pieces = token.split('.')
    if len(pieces) != 3:
        _deny()
    header, claims = _json_object(pieces[0]), _json_object(pieces[1])
    if (header.get('alg') != 'RS256' or header.get('typ', 'JWT') != 'JWT'
            or 'crit' in header or not isinstance(header.get('kid'), str)
            or not 1 <= len(header['kid']) <= 256):
        _deny()
    public_key = _public_key(jwks, header['kid'])
    signature = _decode_segment(pieces[2])
    try:
        public_key.verify(signature, (pieces[0] + '.' + pieces[1]).encode('ascii'),
                          padding.PKCS1v15(), hashes.SHA256())
    except (InvalidSignature, ValueError, TypeError):
        _deny()
    if claims.get('iss') != issuer:
        _deny()
    subject = claims.get('sub')
    if not isinstance(subject, str) or not 1 <= len(subject) <= 512 or any(ord(c) < 32 for c in subject):
        _deny()
    audience = claims.get('aud')
    if isinstance(audience, str):
        audiences = [audience]
    elif (isinstance(audience, list) and 1 <= len(audience) <= 16
          and all(isinstance(value, str) and 1 <= len(value) <= 512 for value in audience)
          and len(set(audience)) == len(audience)):
        audiences = audience
    else:
        _deny()
    if client_id not in audiences:
        _deny()
    authorized_party = claims.get('azp')
    if ((len(audiences) > 1 and authorized_party != client_id)
            or (authorized_party is not None and authorized_party != client_id)):
        _deny()
    issued, expires, auth_time = claims.get('iat'), claims.get('exp'), claims.get('auth_time')
    not_before = claims.get('nbf', 0)
    if not all(_integer(value) for value in (issued, expires, auth_time, not_before)):
        _deny()
    current = int(time.time()) if now is None else now
    if (type(current) is not int or issued < 0 or auth_time < 0 or expires <= current - clock_skew_seconds
            or issued > current + clock_skew_seconds or not_before > current + clock_skew_seconds
            or issued > expires or expires - issued > 3600 or auth_time > issued + clock_skew_seconds
            or not_before > expires or current - auth_time > max_auth_age_seconds + clock_skew_seconds
            or auth_time > current + clock_skew_seconds):
        _deny()
    token_nonce = claims.get('nonce')
    if (not isinstance(token_nonce, str) or not token_nonce.isascii()
            or not hmac.compare_digest(token_nonce, nonce)):
        _deny()
    amr = claims.get('amr', [])
    acr = claims.get('acr')
    if (not isinstance(amr, list) or len(amr) > 16
            or any(not isinstance(value, str) or not 1 <= len(value) <= 128 for value in amr)
            or (acr is not None and (not isinstance(acr, str) or not 1 <= len(acr) <= 256))):
        _deny()
    if not (allowed_amr.intersection(amr) or (isinstance(acr, str) and acr in allowed_acr)):
        _deny()
    return {
        'issuer': issuer,
        'subject': subject,
        'client_id': client_id,
        'issued_at': issued,
        'expires_at': expires,
        'auth_time': auth_time,
        'amr': tuple(amr),
        'acr': acr,
    }
