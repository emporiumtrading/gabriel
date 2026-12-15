"""Private installation certificates and fail-closed encrypted-object restoration."""
import io
from pathlib import Path
import ssl
import subprocess
import tarfile

import pytest
from cryptography import x509
from cryptography.x509.oid import ExtendedKeyUsageOID

from gabriel.identity.installation import restore_objects,tls
from tooling.scripts.gabriel_toolbus_prepare import prepare as toolbus_tls


def archive(entries):
    stream=io.BytesIO()
    with tarfile.open(fileobj=stream,mode='w:gz') as output:
        for name,body,kind in entries:
            member=tarfile.TarInfo(name)
            member.type=kind
            member.size=len(body) if kind==tarfile.REGTYPE else 0
            if kind==tarfile.SYMTYPE: member.linkname='../outside'
            output.addfile(member,io.BytesIO(body) if member.isfile() else None)
    stream.seek(0)
    return stream


def test_installation_tls_names_usage_and_no_signing_key_retained(tmp_path):
    assert tls(tmp_path)=={'certificate_days':30}
    assert set(p.name for p in tmp_path.iterdir())=={'ca.pem','server.pem','server.key'}
    ca=x509.load_pem_x509_certificate((tmp_path/'ca.pem').read_bytes())
    leaf=x509.load_pem_x509_certificate((tmp_path/'server.pem').read_bytes())
    assert ca.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert not leaf.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    assert ExtendedKeyUsageOID.SERVER_AUTH in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
    assert leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)==['localhost']
    assert str(leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress)[0])=='127.0.0.1'
    ssl.create_default_context(cafile=str(tmp_path/'ca.pem'))
    with pytest.raises(ValueError): tls(tmp_path)


def test_toolbus_tls_has_strict_ca_and_distinct_service_certificate_profiles(tmp_path):
    directory=toolbus_tls(tmp_path/'toolbus')
    assert set(p.name for p in directory.iterdir())=={'ca.pem','hermes.pem','hermes.key','hermes.token','tools.pem','tools.key','tools.token'}
    ca=x509.load_pem_x509_certificate((directory/'ca.pem').read_bytes())
    ca_constraints=ca.extensions.get_extension_for_class(x509.BasicConstraints)
    ca_usage=ca.extensions.get_extension_for_class(x509.KeyUsage)
    assert ca_constraints.critical and ca_constraints.value.ca and ca_constraints.value.path_length==0
    assert ca_usage.critical and ca_usage.value.key_cert_sign and ca_usage.value.crl_sign
    public_keys=[]
    for service,dns_name in (('hermes','hermes'),('tools','investigation-tools')):
        leaf=x509.load_pem_x509_certificate((directory/(service+'.pem')).read_bytes())
        leaf_constraints=leaf.extensions.get_extension_for_class(x509.BasicConstraints)
        leaf_usage=leaf.extensions.get_extension_for_class(x509.KeyUsage)
        assert leaf_constraints.critical and not leaf_constraints.value.ca
        assert leaf_usage.critical and leaf_usage.value.digital_signature and leaf_usage.value.key_encipherment
        assert ExtendedKeyUsageOID.SERVER_AUTH in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value
        names=leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        assert names.get_values_for_type(x509.DNSName)==[dns_name,'localhost']
        assert str(names.get_values_for_type(x509.IPAddress)[0])=='127.0.0.1'
        public_keys.append(leaf.public_key().public_numbers().n)
        verified=subprocess.run(['openssl','verify','-x509_strict','-purpose','sslserver',
            '-CAfile',str(directory/'ca.pem'),str(directory/(service+'.pem'))],capture_output=True,text=True)
        assert verified.returncode==0,verified.stderr
    assert len(set(public_keys))==2
    tokens=[(directory/'hermes.token').read_text().strip(),(directory/'tools.token').read_text().strip()]
    assert len(tokens[0])==len(tokens[1])==64 and tokens[0]!=tokens[1]


def test_encrypted_objects_restore_exactly_and_refuse_nonempty_target(tmp_path,monkeypatch):
    monkeypatch.setenv('GABRIEL_EVIDENCE_ROOT',str(tmp_path))
    name='./'+'a'*32+'.gbe';body=b'generated-encrypted-object-fixture'*2
    assert restore_objects(archive([(name,body,tarfile.REGTYPE)]))=={'restored_objects':1}
    assert (tmp_path/Path(name).name).read_bytes()==body
    with pytest.raises(ValueError): restore_objects(archive([]))


@pytest.mark.parametrize('name,body,kind',[
    ('../outside',b'x'*32,tarfile.REGTYPE),
    ('./'+'a'*32+'.gbe',b'',tarfile.SYMTYPE),
    ('./unknown',b'x'*32,tarfile.REGTYPE),
    ('./'+'b'*32+'.gbe',b'x'*28,tarfile.REGTYPE),
    ('./'+'c'*32+'.gbe',b'x'*(128*1024+29),tarfile.REGTYPE),
])
def test_invalid_archive_denied_before_any_objects_published(tmp_path,monkeypatch,name,body,kind):
    monkeypatch.setenv('GABRIEL_EVIDENCE_ROOT',str(tmp_path))
    entries=[('./'+'f'*32+'.gbe',b'x'*32,tarfile.REGTYPE),(name,body,kind)]
    with pytest.raises(ValueError): restore_objects(archive(entries))
    assert list(tmp_path.iterdir())==[]


def test_duplicate_archive_objects_rejected_before_publication(tmp_path,monkeypatch):
    monkeypatch.setenv('GABRIEL_EVIDENCE_ROOT',str(tmp_path))
    entry=('./'+'a'*32+'.gbe',b'x'*32,tarfile.REGTYPE)
    with pytest.raises(ValueError): restore_objects(archive([entry,entry]))
    assert not list(tmp_path.iterdir())


def test_restore_rejects_late_corruption_before_publishing(tmp_path,monkeypatch):
    monkeypatch.setenv('GABRIEL_EVIDENCE_ROOT',str(tmp_path))
    data=archive([(f'./{index:032x}.gbe',b'x'*512,tarfile.REGTYPE) for index in range(16)]).getvalue()
    with pytest.raises(ValueError):
        restore_objects(io.BytesIO(data[:-2]))
    assert not list(tmp_path.iterdir())
