"""PKCE flow behavior with a synthetic issuer; this suite never contacts an IdP."""
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from gabriel.identity.oidc_flow import OIDCFlow
from gabriel.identity.oidc_validation import OIDCAuthenticationDenied


pytestmark=pytest.mark.integration


class Response:
    status=200
    def __init__(self,value): self._value=value
    def read(self,limit): return json.dumps(self._value).encode()[:limit]
    def __enter__(self): return self
    def __exit__(self,*args): pass


class Issuer:
    def __init__(self): self.requests=[]
    def open(self,request,timeout):
        self.requests.append(request)
        if request.full_url.endswith('/.well-known/openid-configuration'):
            return Response(dict(issuer='https://login.example.test/tenant',
                authorization_endpoint='https://login.example.test/authorize',
                token_endpoint='https://login.example.test/token',jwks_uri='https://login.example.test/jwks',
                token_endpoint_auth_methods_supported=['none'],code_challenge_methods_supported=['S256']))
        if request.full_url.endswith('/token'):
            assert timeout==5 and request.method=='POST'
            return Response(dict(token_type='Bearer',id_token='malformed.synthetic.token'))
        if request.full_url.endswith('/jwks'):
            return Response(dict(keys=[]))
        raise AssertionError('unexpected endpoint')


def settings():
    return dict(schema_version=1,issuer='https://login.example.test/tenant',client_id='gabriel-client',
        redirect_uri='https://gabriel.example.test/oidc/callback',
        allowed_endpoint_origins=['https://gabriel.example.test'],allowed_mfa_amr=['otp'],
        allowed_mfa_acr=[],max_auth_age_seconds=600)


def test_pkce_start_is_bound_to_browser_and_callback_state_is_one_time():
    issuer=Issuer();flow=OIDCFlow(settings(),opener=issuer)
    authorization,binding=flow.start()
    params=parse_qs(urlsplit(authorization).query)
    assert params['response_type']==['code'] and params['scope']==['openid']
    assert params['code_challenge_method']==['S256'] and len(params['code_challenge'][0])==43
    assert params['state'] and params['nonce'] and 'code_verifier' not in params
    state=params['state'][0]
    with pytest.raises(OIDCAuthenticationDenied): flow.finish(state,'synthetic-code','wrong-browser-binding')
    assert len(issuer.requests)==1
    with pytest.raises(OIDCAuthenticationDenied): flow.finish(state,'synthetic-code',binding)
    assert len(issuer.requests)==3
    with pytest.raises(OIDCAuthenticationDenied): flow.finish(state,'synthetic-code',binding)
    assert len(issuer.requests)==3


def test_configuration_requires_explicit_mfa_and_same_origin_redirect():
    with pytest.raises(ValueError,match='explicit_mfa_policy_required'):
        OIDCFlow(dict(settings(),allowed_mfa_amr=[],allowed_mfa_acr=[]))
    with pytest.raises(ValueError,match='invalid_oidc_redirect_origin'):
        OIDCFlow(dict(settings(),redirect_uri='https://attacker.example.test/oidc/callback'))


def test_installation_oidc_settings_are_validated_offline_and_kept_private(tmp_path,monkeypatch):
    import gabriel.identity.installation as installation
    import gabriel.identity.oidc_flow as oidc_flow
    from gabriel.identity.checkpoints import read_document

    def deny_network(*args,**kwargs): raise AssertionError('offline configuration attempted network access')
    monkeypatch.setattr(oidc_flow,'build_opener',deny_network)
    monkeypatch.setattr(installation,'ROOT',tmp_path)
    value=settings()
    value['redirect_uri']='https://localhost:8444/oidc/callback'
    value['allowed_endpoint_origins'].append('https://localhost:8444')
    result=installation.configure_oidc({'port':8444,'settings':value})
    assert result==dict(configured=True,callback=value['redirect_uri'],network_requests=0)
    stored=read_document(tmp_path/'oidc-settings.json',private=True)
    assert stored==value
    assert (tmp_path/'oidc-settings.json').stat().st_mode & 0o077==0
    assert installation.check_oidc({'port':8444})==result
    with pytest.raises(ValueError,match='oidc_callback_uri_mismatch'):
        installation.configure_oidc({'port':9444,'settings':value})

