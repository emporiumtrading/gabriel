"""Offline OIDC ID-token checks; these tests do not contact an identity provider."""
import base64
import json

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from gabriel.identity.oidc_validation import OIDCAuthenticationDenied, validate_oidc_id_token


def _b64(value):
    return base64.urlsafe_b64encode(value).rstrip(b'=').decode('ascii')


def _segment(value):
    return _b64(json.dumps(value, separators=(',', ':')).encode('utf-8'))


@pytest.fixture(scope='module')
def signing_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope='module')
def jwks(signing_key):
    numbers = signing_key.public_key().public_numbers()
    def number(value):
        return _b64(value.to_bytes((value.bit_length() + 7) // 8, 'big'))
    return [{'kty': 'RSA', 'use': 'sig', 'alg': 'RS256', 'kid': 'idp-key-1',
             'n': number(numbers.n), 'e': number(numbers.e)}]


def _token(signing_key, claims, *, header=None, raw_claims=None):
    header = header or {'alg': 'RS256', 'typ': 'JWT', 'kid': 'idp-key-1'}
    first = _segment(header)
    second = _segment(claims) if raw_claims is None else _b64(raw_claims)
    message = (first + '.' + second).encode('ascii')
    signature = signing_key.sign(message, padding.PKCS1v15(), hashes.SHA256())
    return first + '.' + second + '.' + _b64(signature)


def _claims(now):
    return {'iss': 'https://login.example.test/tenant', 'sub': 'stable-subject-7',
            'aud': 'gabriel-client', 'iat': now, 'exp': now + 300,
            'auth_time': now - 30, 'nonce': 'nonce_0123456789abcdef',
            'amr': ['pwd', 'otp'], 'acr': 'urn:example:loa:mfa',
            'email': 'analyst@example.test', 'groups': ['admins']}


def _validate(token, jwks, *, now=1_800_000_000, **kwargs):
    return validate_oidc_id_token(
        token, jwks, issuer='https://login.example.test/tenant',
        client_id='gabriel-client', nonce='nonce_0123456789abcdef', now=now,
        allowed_mfa_amr=('otp',), **kwargs)


def test_valid_mfa_token_returns_only_stable_identity_and_time_claims(signing_key, jwks):
    result = _validate(_token(signing_key, _claims(1_800_000_000)), jwks)
    assert result == {
        'issuer': 'https://login.example.test/tenant', 'subject': 'stable-subject-7',
        'client_id': 'gabriel-client', 'issued_at': 1_800_000_000,
        'expires_at': 1_800_000_300, 'auth_time': 1_799_999_970,
        'amr': ('pwd', 'otp'), 'acr': 'urn:example:loa:mfa',
    }
    assert 'email' not in result and 'groups' not in result and 'role' not in result


@pytest.mark.parametrize('change', [
    {'iss': 'https://attacker.example/'}, {'aud': 'other-client'},
    {'nonce': 'different-nonce'}, {'exp': 1_799_999_000},
    {'auth_time': 1_799_000_000}, {'amr': ['pwd']},
])
def test_invalid_issuer_audience_nonce_expiry_recent_auth_or_mfa_is_denied(signing_key, jwks, change):
    claims = _claims(1_800_000_000)
    claims.update(change)
    with pytest.raises(OIDCAuthenticationDenied, match='federated_identity_denied'):
        _validate(_token(signing_key, claims), jwks)


def test_acr_can_satisfy_an_explicit_mfa_policy(signing_key, jwks):
    claims = _claims(1_800_000_000)
    claims['amr'] = ['pwd']
    result = validate_oidc_id_token(
        _token(signing_key, claims), jwks,
        issuer='https://login.example.test/tenant', client_id='gabriel-client',
        nonce='nonce_0123456789abcdef', now=1_800_000_000,
        allowed_mfa_acr=('urn:example:loa:mfa',))
    assert result['subject'] == 'stable-subject-7'


def test_mfa_policy_is_required_and_unrecognized_values_fail_closed(signing_key, jwks):
    token = _token(signing_key, _claims(1_800_000_000))
    with pytest.raises(OIDCAuthenticationDenied):
        validate_oidc_id_token(token, jwks, issuer='https://login.example.test/tenant',
                               client_id='gabriel-client', nonce='nonce_0123456789abcdef',
                               now=1_800_000_000)
    with pytest.raises(OIDCAuthenticationDenied):
        validate_oidc_id_token(token, jwks, issuer='https://login.example.test/tenant',
                               client_id='gabriel-client', nonce='nonce_0123456789abcdef',
                               now=1_800_000_000, allowed_mfa_amr=('webauthn',))


def test_multi_audience_requires_matching_authorized_party(signing_key, jwks):
    claims = _claims(1_800_000_000)
    claims['aud'] = ['gabriel-client', 'another-client']
    with pytest.raises(OIDCAuthenticationDenied):
        _validate(_token(signing_key, claims), jwks)
    claims['azp'] = 'gabriel-client'
    assert _validate(_token(signing_key, claims), jwks)['subject'] == 'stable-subject-7'


def test_signature_key_and_algorithm_must_be_unambiguous(signing_key, jwks):
    token = _token(signing_key, _claims(1_800_000_000))
    with pytest.raises(OIDCAuthenticationDenied):
        _validate(token, jwks + jwks)
    with pytest.raises(OIDCAuthenticationDenied):
        _validate(_token(signing_key, _claims(1_800_000_000), header={'alg': 'none', 'kid': 'idp-key-1'}), jwks)
    prefix, signature = token.rsplit('.', 1)
    altered = prefix + '.' + ('A' if signature[0] != 'A' else 'B') + signature[1:]
    with pytest.raises(OIDCAuthenticationDenied):
        _validate(altered, jwks)


def test_duplicate_json_claim_names_are_rejected(signing_key, jwks):
    raw = b'{"iss":"https://login.example.test/tenant","iss":"https://attacker.example/"}'
    with pytest.raises(OIDCAuthenticationDenied):
        _validate(_token(signing_key, {}, raw_claims=raw), jwks)


@pytest.mark.parametrize('mfa', [True, False])
def test_signed_callback_checks_mfa_minimizes_claims_and_consumes_state(signing_key, jwks, mfa):
    """Complete a simulated issuer exchange without any network or real account."""
    from time import time
    from urllib.parse import parse_qs, urlsplit
    from gabriel.identity.oidc_flow import OIDCFlow
    from testing.gabriel_identity.test_oidc_flow_integration import Issuer, Response, settings

    class SignedIssuer(Issuer):
        def open(self, request, timeout):
            if request.full_url.endswith('/token'):
                form = parse_qs(request.data.decode('ascii'))
                assert form['grant_type'] == ['authorization_code']
                assert form['code'] == ['synthetic-code']
                assert len(form['code_verifier'][0]) >= 43
                return Response(dict(token_type='Bearer', id_token=self.token))
            if request.full_url.endswith('/jwks'):
                return Response(dict(keys=jwks))
            return super().open(request, timeout)

    issuer = SignedIssuer()
    flow = OIDCFlow(settings(), opener=issuer)
    url, browser = flow.start()
    params = parse_qs(urlsplit(url).query)
    state = params['state'][0]
    claims = dict(_claims(int(time())), nonce=params['nonce'][0])
    if not mfa:
        claims['amr'] = ['pwd']
    issuer.token = _token(signing_key, claims)
    if mfa:
        result = flow.finish(state, 'synthetic-code', browser)
        assert result['subject'] == claims['sub']
        assert not {'email', 'groups', 'role', 'id_token'} & result.keys()
    else:
        with pytest.raises(OIDCAuthenticationDenied):
            flow.finish(state, 'synthetic-code', browser)
    with pytest.raises(OIDCAuthenticationDenied):
        flow.finish(state, 'synthetic-code', browser)
