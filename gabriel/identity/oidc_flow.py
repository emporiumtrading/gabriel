"""PKCE authorization-code exchange for a preconfigured OIDC issuer.

Provider claims are reduced by oidc_validation before the caller maps a
verified issuer/subject pair to an existing Gabriel membership.
"""
import base64
from hashlib import sha256
import hmac
import json
import secrets
from threading import RLock
import time
from urllib.parse import urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener

from gabriel.identity.oidc_validation import OIDCAuthenticationDenied, validate_oidc_id_token


MAX_RESPONSE_BYTES = 1_048_576
PENDING_TTL_SECONDS = 600


def _pairs(pairs):
    value={}
    for key,item in pairs:
        if key in value: raise ValueError('duplicate_oidc_json_key')
        value[key]=item
    return value


def _json(data):
    result=json.loads(data,object_pairs_hook=_pairs)
    if type(result) is not dict: raise ValueError('invalid_oidc_json')
    return result


def _origin(value):
    try: parts=urlsplit(value)
    except (TypeError,ValueError): raise ValueError('invalid_oidc_url') from None
    if (parts.scheme!='https' or not parts.hostname or parts.username or parts.password
            or parts.query or parts.fragment):
        raise ValueError('invalid_oidc_url')
    try: port=parts.port
    except ValueError: raise ValueError('invalid_oidc_url') from None
    return 'https://'+parts.hostname.lower()+(':'+str(port) if port and port!=443 else '')


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        raise OIDCAuthenticationDenied('federated_identity_denied')


class OIDCFlow:
    def __init__(self, settings, *, opener=None, clock=time.monotonic):
        required={'schema_version','issuer','client_id','redirect_uri','allowed_endpoint_origins',
                  'allowed_mfa_amr','allowed_mfa_acr','max_auth_age_seconds'}
        if type(settings) is not dict or set(settings)!=required or settings['schema_version']!=1:
            raise ValueError('invalid_oidc_settings')
        issuer=settings['issuer'];client_id=settings['client_id'];redirect_uri=settings['redirect_uri']
        if not all(type(x) is str for x in (issuer,client_id,redirect_uri)):
            raise ValueError('invalid_oidc_settings')
        issuer_origin=_origin(issuer);redirect_origin=_origin(redirect_uri)
        if (not isinstance(issuer,str) or not isinstance(client_id,str) or not 1<=len(client_id)<=512
                or not isinstance(redirect_uri,str) or not redirect_uri.endswith('/oidc/callback')
                or not isinstance(settings['allowed_endpoint_origins'],list)
                or not isinstance(settings['allowed_mfa_amr'],list)
                or not isinstance(settings['allowed_mfa_acr'],list)
                or type(settings['max_auth_age_seconds']) is not int
                or not 1<=settings['max_auth_age_seconds']<=3600):
            raise ValueError('invalid_oidc_settings')
        allowed={issuer_origin}
        for origin in settings['allowed_endpoint_origins']:
            if type(origin) is not str or _origin(origin)!=origin.rstrip('/'):
                raise ValueError('invalid_oidc_endpoint_origin')
            allowed.add(_origin(origin))
        if redirect_origin not in allowed:
            raise ValueError('invalid_oidc_redirect_origin')
        amr_values=settings['allowed_mfa_amr'];acr_values=settings['allowed_mfa_acr']
        if (any(type(x) is not str or not 1<=len(x)<=128 for x in amr_values)
                or any(type(x) is not str or not 1<=len(x)<=256 for x in acr_values)):
            raise ValueError('explicit_mfa_policy_required')
        amr=set(amr_values);acr=set(acr_values)
        if not amr and not acr:
            raise ValueError('explicit_mfa_policy_required')
        self.issuer=issuer;self.client_id=client_id;self.redirect_uri=redirect_uri
        self.allowed_origins=allowed;self.allowed_amr=tuple(amr);self.allowed_acr=tuple(acr)
        self.max_auth_age_seconds=settings['max_auth_age_seconds']
        self._opener=opener
        self._clock=clock;self._pending={};self._lock=RLock();self._metadata=None;self._metadata_at=0

    def _request_json(self,url,data=None):
        headers={'Accept':'application/json'}
        if data is not None: headers['Content-Type']='application/x-www-form-urlencoded'
        request=Request(url,data=data,headers=headers,method='POST' if data is not None else 'GET')
        try:
            # Installation checks validate settings without initializing HTTP.
            with self._lock:
                if self._opener is None:
                    self._opener=build_opener(_NoRedirect())
            with self._opener.open(request,timeout=5) as response:
                if response.status!=200: raise OIDCAuthenticationDenied('federated_identity_denied')
                body=response.read(MAX_RESPONSE_BYTES+1)
            if len(body)>MAX_RESPONSE_BYTES: raise OIDCAuthenticationDenied('federated_identity_denied')
            return _json(body)
        except OIDCAuthenticationDenied: raise
        except Exception: raise OIDCAuthenticationDenied('federated_identity_denied') from None

    def _endpoint(self,value):
        try: valid=type(value) is str and _origin(value) in self.allowed_origins
        except ValueError: valid=False
        if not valid:
            raise OIDCAuthenticationDenied('federated_identity_denied')
        return value

    def _discovery(self):
        now=self._clock()
        if self._metadata is not None and now-self._metadata_at<300:
            return self._metadata
        metadata=self._request_json(self.issuer.rstrip('/')+'/.well-known/openid-configuration')
        if metadata.get('issuer')!=self.issuer:
            raise OIDCAuthenticationDenied('federated_identity_denied')
        methods=metadata.get('token_endpoint_auth_methods_supported')
        challenges=metadata.get('code_challenge_methods_supported')
        if (methods is not None and (type(methods) is not list or 'none' not in methods)
                or challenges is not None and (type(challenges) is not list or 'S256' not in challenges)):
            raise OIDCAuthenticationDenied('federated_identity_denied')
        endpoints={key:self._endpoint(metadata.get(key)) for key in
            ('authorization_endpoint','token_endpoint','jwks_uri')}
        result=dict(endpoints)
        self._metadata=result;self._metadata_at=now
        return result

    def start(self):
        metadata=self._discovery()
        now=self._clock()
        with self._lock:
            self._pending={key:value for key,value in self._pending.items()
                if now-value['created']<PENDING_TTL_SECONDS}
            if len(self._pending)>=256: raise OIDCAuthenticationDenied('federated_identity_denied')
            state=secrets.token_urlsafe(32);nonce=secrets.token_urlsafe(32)
            verifier=secrets.token_urlsafe(48);binding=secrets.token_urlsafe(32)
            challenge=base64.urlsafe_b64encode(sha256(verifier.encode('ascii')).digest()).rstrip(b'=').decode('ascii')
            self._pending[state]=dict(created=now,nonce=nonce,verifier=verifier,
                binding=sha256(binding.encode('ascii')).hexdigest())
        params=urlencode({'response_type':'code','client_id':self.client_id,'redirect_uri':self.redirect_uri,
            'scope':'openid','state':state,'nonce':nonce,'code_challenge':challenge,
            'code_challenge_method':'S256','max_age':str(self.max_auth_age_seconds),'prompt':'login'})
        return metadata['authorization_endpoint']+'?'+params,binding

    def finish(self,state,code,binding):
        if (type(state) is not str or not 32<=len(state)<=128 or type(code) is not str
                or not 1<=len(code)<=4096 or not code.isascii() or type(binding) is not str
                or not 32<=len(binding)<=128 or not binding.isascii()):
            raise OIDCAuthenticationDenied('federated_identity_denied')
        with self._lock:
            pending=self._pending.get(state)
            if pending is None:
                raise OIDCAuthenticationDenied('federated_identity_denied')
            if self._clock()-pending['created']>=PENDING_TTL_SECONDS:
                self._pending.pop(state,None)
                raise OIDCAuthenticationDenied('federated_identity_denied')
            if not hmac.compare_digest(pending['binding'],sha256(binding.encode('ascii')).hexdigest()):
                raise OIDCAuthenticationDenied('federated_identity_denied')
            self._pending.pop(state,None)
        metadata=self._discovery()
        form=urlencode({'grant_type':'authorization_code','code':code,'redirect_uri':self.redirect_uri,
            'client_id':self.client_id,'code_verifier':pending['verifier']}).encode('ascii')
        token_response=self._request_json(metadata['token_endpoint'],form)
        token=token_response.get('id_token')
        token_type=token_response.get('token_type','Bearer')
        if type(token) is not str or type(token_type) is not str or token_type.lower()!='bearer':
            raise OIDCAuthenticationDenied('federated_identity_denied')
        jwks=self._request_json(metadata['jwks_uri'])
        return validate_oidc_id_token(token,jwks,issuer=self.issuer,client_id=self.client_id,
            nonce=pending['nonce'],allowed_mfa_amr=self.allowed_amr,allowed_mfa_acr=self.allowed_acr,
            max_auth_age_seconds=self.max_auth_age_seconds)

    def discard(self,state,binding):
        if type(state) is not str or type(binding) is not str: return False
        with self._lock:
            pending=self._pending.get(state)
            if not pending or not hmac.compare_digest(pending['binding'],sha256(binding.encode('utf-8')).hexdigest()):
                return False
            self._pending.pop(state,None)
            return True
