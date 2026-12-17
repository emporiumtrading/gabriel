#!/usr/bin/env python3
"""Generate a private CA and distinct service identities for Gabriel's tool bus."""
import argparse
import os
from pathlib import Path
import secrets
import stat
import subprocess


def run(*args):
    subprocess.run(args,check=True,stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,env={'PATH':os.environ.get('PATH','/usr/bin:/bin')})


def prepare(directory):
    directory=directory.resolve()
    repo=Path(__file__).resolve().parents[2]
    if directory==repo or repo in directory.parents or directory.exists():
        raise ValueError('new external toolbus directory required')
    directory.mkdir(mode=0o700)
    ca_key=directory/'ca.key';ca=directory/'ca.pem'
    run('openssl','req','-x509','-newkey','rsa:3072','-nodes','-days','31','-sha256',
        '-subj','/CN=Gabriel private tool bus CA',
        '-addext','basicConstraints=critical,CA:TRUE,pathlen:0',
        '-addext','keyUsage=critical,keyCertSign,cRLSign',
        '-addext','subjectKeyIdentifier=hash',
        '-keyout',str(ca_key),'-out',str(ca))

    def service_certificate(name, common_name, dns_name):
        key=directory/(name+'.key');request=directory/(name+'.csr')
        certificate=directory/(name+'.pem');extensions=directory/(name+'.cnf')
        extensions.write_text('basicConstraints=critical,CA:FALSE\n'
            'subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid:always\n'
            'subjectAltName=DNS:'+dns_name+',DNS:localhost,IP:127.0.0.1\n'
            'extendedKeyUsage=serverAuth\nkeyUsage=critical,digitalSignature,keyEncipherment\n')
        run('openssl','req','-new','-newkey','rsa:3072','-nodes','-sha256','-subj','/CN='+common_name,
            '-keyout',str(key),'-out',str(request))
        run('openssl','x509','-req','-in',str(request),'-CA',str(ca),'-CAkey',str(ca_key),'-CAcreateserial',
            '-days','30','-sha256','-extfile',str(extensions),'-out',str(certificate))
        (directory/(name+'.token')).write_text(secrets.token_hex(32)+'\n')

    service_certificate('hermes','Gabriel Hermes tool bus','hermes')
    service_certificate('tools','Gabriel investigation tools tool bus','investigation-tools')
    expected={'ca.pem','hermes.pem','hermes.key','hermes.token','tools.pem','tools.key','tools.token'}
    for path in directory.iterdir():
        if path.name not in expected: path.unlink()
    for path in directory.iterdir(): path.chmod(stat.S_IRUSR|stat.S_IRGRP|stat.S_IROTH)
    return directory


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('directory',type=Path)
    args=parser.parse_args()
    try: prepare(args.directory)
    except (ValueError,OSError,subprocess.SubprocessError) as exc: parser.exit(2,str(exc)+'\n')
    print('Prepared private tool-bus transport material; no credentials printed.')


if __name__=='__main__': main()
