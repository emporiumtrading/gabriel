"""Single-attempt fixed-host model transports; no arbitrary hosts or redirects."""
import http.client
import os
import ssl

from gabriel.identity.model_evaluation import canonical
from gabriel.identity.model_protocol import ProbeError,decode

AI_EGRESS_PROXY='ai-egress-proxy:8085'


def _credential(value):
    secret=value.reveal()
    if not isinstance(secret,str) or not 20<=len(secret)<=512 or not secret.isascii() or any(c.isspace() for c in secret):
        raise ProbeError('provider_credential_invalid')
    return secret


def _connection(host):
    context=ssl.create_default_context()
    proxy=os.environ.get('GABRIEL_AI_EGRESS_PROXY','')
    if not proxy:
        return http.client.HTTPSConnection(host,443,timeout=30,context=context)
    if proxy!=AI_EGRESS_PROXY:
        raise ProbeError('ai_egress_proxy_invalid')
    proxy_host='ai-egress-proxy'
    if os.environ.get('GABRIEL_FREE_E2')=='1':
        from gabriel.identity.model_routes import FREE_HOSTS
        for provider, endpoint in FREE_HOSTS.items():
            if host==endpoint:
                proxy_host='free-'+provider
    client=http.client.HTTPSConnection(proxy_host,8085,timeout=30,context=context)
    client.set_tunnel(host,443)
    return client


def _request(host,secret,method,path,payload,allowed,headers,*,response_limit=131072):
    if (method,path) not in allowed:
        raise ProbeError('model_transport_endpoint_denied')
    if (method=='POST')!=(payload is not None):
        raise ProbeError('model_transport_payload_denied')
    body=canonical(payload) if payload is not None else None
    if body is not None and len(body)>7000:
        raise ProbeError('model_transport_input_limit')
    client=_connection(host)
    try:
        client.request(method,path,body=body,headers=headers)
        response=client.getresponse()
        if response.status!=200:
            raise ProbeError('provider_http_'+str(response.status))
        if 'application/json' not in response.getheader('Content-Type','').lower():
            raise ProbeError('provider_content_type_invalid')
        raw=response.read(response_limit+1)
        if len(raw)>response_limit or secret.encode() in raw:
            raise ProbeError('provider_response_rejected')
        return decode(raw)
    except ProbeError: raise
    except (OSError,http.client.HTTPException,ValueError,RecursionError):
        raise ProbeError('provider_transport_unresolved') from None
    finally: client.close()


class OpenRouterTransport:
    def __init__(self,credential):
        self._secret=_credential(credential)

    def __repr__(self): return '<OpenRouterTransport credential=redacted>'

    def request(self,method,path,payload=None):
        headers={'Content-Type':'application/json','Accept':'application/json','X-OpenRouter-Title':'Gabriel bounded model evaluation'}
        if path!='/api/v1/endpoints/zdr': headers['Authorization']='Bearer '+self._secret
        return _request('openrouter.ai',self._secret,method,path,payload,
            {('GET','/api/v1/key'),('GET','/api/v1/credits'),('GET','/api/v1/endpoints/zdr'),('POST','/api/v1/chat/completions')},
            headers,response_limit=4*1024*1024 if path=='/api/v1/endpoints/zdr' else 131072)


class DeepInfraTransport:
    """Bounded DeepInfra OpenAI-compatible transport with fixed paths."""
    def __init__(self,credential):
        self._secret=_credential(credential)

    def __repr__(self): return '<DeepInfraTransport credential=redacted>'

    def request(self,method,path,payload=None):
        if path=='/api/v1/chat/completions':
            path='/v1/openai/chat/completions'
        headers={'Content-Type':'application/json','Accept':'application/json','Authorization':'Bearer '+self._secret}
        return _request('api.deepinfra.com',self._secret,method,path,payload,
            {('GET','/v1/me/rate_limit'),('GET','/v1/openai/models'),('POST','/v1/openai/chat/completions')},headers)


class FreeOnlyTransport:
    """No general-purpose URL, redirects, automatic retries or alternate providers."""
    def __init__(self, provider, credential, *, confirmed_plan, account=''):
        import re
        from gabriel.identity.model_routes import FREE_HOSTS
        if provider not in FREE_HOSTS or confirmed_plan != provider + ':free':
            raise ProbeError('free_plan_confirmation_required')
        if os.environ.get('GABRIEL_AI_EGRESS_PROXY') != AI_EGRESS_PROXY:
            raise ProbeError('free_proxy_required')
        if provider == 'cloudflare':
            if not re.fullmatch('[a-f0-9]{32}', account):
                raise ProbeError('cloudflare_account_id_required')
            self.path = '/client/v4/accounts/' + account + '/ai/v1/chat/completions'
        else:
            if account:
                raise ProbeError('unexpected_account')
            self.path = '/openai/v1/chat/completions'
        self.provider = provider
        self._secret = _credential(credential)
        if (provider == 'groq') != self._secret.startswith('gsk_') or self._secret.startswith('sk-'):
            raise ProbeError('credential_provider_mismatch')

    def send(self, body):
        from gabriel.identity.model_routes import FREE_HOSTS, FREE_MODEL, parameters, upstream_model
        options = parameters(FREE_MODEL, self.provider)
        if (os.environ.get('GABRIEL_AI_EGRESS_PROXY') != AI_EGRESS_PROXY
                or body.get('model') != upstream_model(FREE_MODEL,self.provider)
                or set(body) != set(options) | {'model','messages'}
                or canonical({k:body[k] for k in options}) != canonical(options)):
            raise ProbeError('free_only_route_mismatch')
        headers = {'Authorization':'Bearer '+self._secret, 'Content-Type':'application/json',
                   'Accept':'application/json'}
        return _request(FREE_HOSTS[self.provider],self._secret,'POST',self.path,body,
                        {('POST',self.path)},headers)

    def check_model(self):
        from gabriel.identity.model_routes import FREE_HOSTS, FREE_MODEL, upstream_model
        model=upstream_model(FREE_MODEL,self.provider)
        path=('/openai/v1/models' if self.provider=='groq' else
              self.path.split('/ai/v1/')[0]+'/ai/models/search?search=gpt-oss-120b')
        data=_request(FREE_HOSTS[self.provider],self._secret,'GET',path,None,{('GET',path)},
                      {'Authorization':'Bearer '+self._secret,'Accept':'application/json'})
        if self.provider=='groq':
            available=any(row.get('id')==model and row.get('active',True) for row in data['data'])
        else:
            available=data['success'] is True and any(row.get('name')==model for row in data['result'])
        if not available:
            raise ProbeError('model_unavailable')
