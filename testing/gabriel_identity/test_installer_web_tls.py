"""Web TLS renewal keeps the exact trusted generation explicit and bounded."""
import json
from pathlib import Path
import sys

import pytest

sys.path.insert(0,str(Path(__file__).parents[2]/'tooling'/'scripts'))
import gabriel_install as installer


def config():
    return dict(schema_version=2,purpose='gabriel-local-test-installation-v1',project='gabriel-install-'+'a'*16,
        port=8444,image='sha256:'+'d'*64,production_admitted=False,source_commit='a'*40,source_tree_sha1='b'*40,
        operator_supplied_image=False,image_config_sha256='c'*64,provenance_override=None)


def private_directory(path):
    path.mkdir(mode=0o700)
    path.chmod(0o700)
    return path


def write_web_tls(directory,body):
    private_directory(directory)
    for name in ('ca.pem','server.pem','server.key'):
        (directory/name).write_text(body+':'+name+'\n')


def installation_root(tmp_path):
    root=private_directory(tmp_path/'installation')
    installer.write(root/'installation.json',config())
    write_web_tls(root/'tls','original')
    generation='toolbus-tls-'+'0'*32
    directory=private_directory(root/generation)
    for name in ('ca.pem','hermes.pem','hermes.key','hermes.token','tools.pem','tools.key','tools.token'):
        (directory/name).write_text('generated test artifact\n')
    installer.write(root/'toolbus-tls.json',{'directory':generation})
    return root


def generated_web_tls(events=None):
    def generate(directory,image,*,database=False):
        assert database is False
        if events is not None:events.append(('prepare_tls',Path(directory).name))
        write_web_tls(Path(directory),'renewed')
    return generate


def test_legacy_installation_uses_fixed_web_tls_directory(tmp_path):
    root=installation_root(tmp_path)
    app=installer.Installation(root)
    assert app.env['GABRIEL_WEB_TLS_DIR']==str(root/'tls')
    assert app.web_tls_generation is None


def test_receipt_installation_uses_exact_generation(tmp_path):
    root=installation_root(tmp_path)
    generation='web-tls-'+'1'*32
    write_web_tls(root/generation,'renewed')
    installer.write(root/'web-tls.json',{'directory':generation})
    app=installer.Installation(root)
    assert app.env['GABRIEL_WEB_TLS_DIR']==str(root/generation)
    assert app.web_tls_generation==generation


@pytest.mark.parametrize('receipt',[
    {'directory':'tls'},
    {'directory':'web-tls-'+'1'*32,'extra':True},
    {'directory':'../tls'},
])
def test_invalid_web_tls_receipt_is_denied(tmp_path,receipt):
    root=installation_root(tmp_path)
    installer.write(root/'web-tls.json',receipt)
    with pytest.raises(ValueError,match='invalid_web_tls_receipt'):
        installer.Installation(root)


def test_invalid_legacy_web_tls_directory_is_denied(tmp_path):
    root=installation_root(tmp_path)
    (root/'tls'/'unexpected').write_text('unexpected\n')
    with pytest.raises(ValueError,match='invalid_web_tls_directory'):
        installer.Installation(root)


def test_publish_web_tls_atomically_records_exact_generation(tmp_path,monkeypatch):
    root=installation_root(tmp_path)
    monkeypatch.setattr(installer,'prepare_tls',generated_web_tls())
    installer.publish_web_tls(root,'sha256:'+'d'*64)
    receipt=json.loads((root/'web-tls.json').read_text())
    assert set(receipt)=={'directory'} and receipt['directory'].startswith('web-tls-')
    directory=root/receipt['directory']
    assert (directory/'ca.pem').read_text().startswith('renewed:')
    assert not list(root.glob('pending-*.json'))


def test_web_tls_history_limit_fails_before_generation(tmp_path,monkeypatch):
    root=installation_root(tmp_path)
    for index in range(16): private_directory(root/('web-tls-'+str(index)*32))
    def forbidden(directory,image,*,database=False):
        raise AssertionError('generation attempted beyond history limit')
    monkeypatch.setattr(installer,'prepare_tls',forbidden)
    with pytest.raises(ValueError,match='web_tls_history_limit_requires_operator_review'):
        installer.publish_web_tls(root,'sha256:'+'d'*64)


def test_renew_web_tls_stops_entry_before_generating_and_switches_compose_input(tmp_path,monkeypatch):
    root=installation_root(tmp_path)
    app=installer.Installation(root)
    events=[]
    monkeypatch.setattr(installer,'validate_installation_image',lambda image:events.append(('validate',image)) or 'c'*64)
    monkeypatch.setattr(installer,'prepare_tls',generated_web_tls(events))
    compose_calls=[]
    def compose(*args,**kwargs):
        compose_calls.append(args)
        events.append(('compose',args))
        return b''
    app.compose=compose
    monkeypatch.setattr(installer,'run',lambda command,**kwargs:events.append(('run',tuple(command))) or b'')
    result=app.renew_web_tls()
    assert result=={'web_tls_renewed':True,'services_stopped':True,'requires_fresh_login':True,'browser_trust_update_required':True}
    assert compose_calls[0]==('stop','local-entry','workbench')
    prepare_index=next(index for index,event in enumerate(events) if event[0]=='prepare_tls')
    assert any(index<prepare_index for index,event in enumerate(events) if event==('compose',('stop','local-entry','workbench')))
    receipt=json.loads((root/'web-tls.json').read_text())
    assert app.env['GABRIEL_WEB_TLS_DIR']==str(root/receipt['directory'])
    assert app.web_tls_generation==receipt['directory']
    assert (root/'tls'/'ca.pem').read_text().startswith('original:')
    assert (root/receipt['directory']/'ca.pem').read_text().startswith('renewed:')


def test_renew_web_tls_cli_dispatches(monkeypatch,tmp_path):
    root=installation_root(tmp_path)
    result={'web_tls_renewed':True}
    class App:
        def renew_web_tls(self):return result
    monkeypatch.setattr(installer,'Installation',lambda path:App())
    monkeypatch.setattr(sys,'argv',['install','renew-web-tls',str(root)])
    assert installer.main()==0
