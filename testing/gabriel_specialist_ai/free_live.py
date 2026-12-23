"""Optional parallel view during an existing run. No bootstrap, claim or case access."""
from contextvars import ContextVar
import os
import secrets
from threading import RLock
import time

from gabriel.identity.cli import read_secret
from gabriel.identity.service import IdentityService
from gabriel.identity.workbench import Workbench, endpoint
from free_settings import PATH, Settings


class LiveWorkbench(Workbench):
    def __init__(self):
        self.service=IdentityService(read_secret('/run/secrets/app_dsn'))
        self.target=endpoint('https://localhost:'+str(int(os.environ['LIVE_PORT'])))
        self.original=endpoint('https://localhost:'+str(int(os.environ['ORIGINAL_PORT'])))
        self._free_e2=Settings()
        self._bootstrap_token=''
        self._request_token=ContextVar('live_token',default=None)
        self._request_csrf=ContextVar('live_csrf',default=None)
        self._csrf=secrets.token_urlsafe(32)
        self._lock=RLock()
        self._window=time.monotonic()
        self._calls=0

    def __call__(self,environ,start_response):
        if environ.get('PATH_INFO')!=PATH:
            start_response('404 Not Found',[('Cache-Control','no-store')])
            return [b'']
        return super().__call__(environ,start_response)

    def _page(self,title,body,principal=None,**kwargs):
        if principal:
            body=('<p><strong>Live view</strong> · Existing keys stay in the original Workbench. '
                  'Use that window to pause its run. Enable Free AI Only here to manage additional connections. '
                  'Groq and Cloudflare can run together. Each has its own pause control.</p>'+body)
        else:
            body+='<p>Open this address in the same Brave profile as the signed-in Workbench and refresh.</p>'
        html=super()._page(title,body,principal,**kwargs).decode()
        # Only local evaluation forms belong to this listener.
        if principal:
            start=html.index('<form method="post" action="/disconnect">')
            end=html.index('</form>',start)+len('</form>')
            html=html[:start]+'<a href="'+self.original+PATH+'">Original provider settings</a>'+html[end:]
        return html.replace('href="/','href="'+self.original+'/').replace(
            'href="'+self.original+PATH+'" aria-current','href="'+PATH+'" aria-current').replace(
            'href="'+self.original+PATH+'">Refresh progress','href="'+PATH+'">Refresh progress').encode()


def create():
    return LiveWorkbench()
