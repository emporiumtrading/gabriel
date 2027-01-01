"""Deterministic, exclusive package publication for the exact reviewed MV3 sources."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import zipfile

ICONS={str(n):f"icon{n}.png" for n in (16,24,32,48,128)}
FILES=set(ICONS.values()) | {'manifest.json','worker.js','channel.js','collector.js','navigator.js','events.js','popup.html','popup.js','popup.css'}
MANIFEST_KEYS={'icons','manifest_version','name','version','minimum_chrome_version','description','permissions',
               'optional_host_permissions','background','action','commands','content_security_policy','incognito'}


def _unique(items):
    result=dict(items)
    if len(result)!=len(items):
        raise ValueError('ambiguous_extension_manifest')
    return result


def reviewed_manifest(data):
    # Additional entry points, background code and optional permissions require review.
    manifest=json.loads(data.decode('utf-8'),object_pairs_hook=_unique)
    if (type(manifest) is not dict or set(manifest)!=MANIFEST_KEYS
            or manifest['manifest_version']!=3 or manifest['version']!='0.4.1'
            or manifest['minimum_chrome_version']!='120'
            or manifest['permissions']!=['activeTab','scripting','storage','alarms']
            or manifest['optional_host_permissions']!=['https://*/*']
            or manifest['background']!={'service_worker':'worker.js','type':'module'}
            or manifest['icons']!=ICONS or manifest['name']!='Gabriel — The Defender'
            or manifest['action']!={'default_icon':ICONS,'default_popup':'popup.html','default_title':'Gabriel — The Defender'}
            or manifest['commands']!={'_execute_action':{'suggested_key':{'default':'Ctrl+Shift+Y'}}}
            or manifest['incognito']!='not_allowed'
            or manifest['content_security_policy']!={'extension_pages':"script-src 'self'; object-src 'none'; base-uri 'none'"}):
        raise ValueError('extension_permission_review_required')
    return manifest


def package(source,output):
    source,output=Path(source),Path(output)
    if source.is_symlink() or not source.is_dir() or {p.name for p in source.iterdir()}!=FILES:
        raise ValueError('exact_extension_sources_required')
    if any((source/name).is_symlink() or not (source/name).is_file() for name in FILES):
        raise ValueError('regular_extension_sources_required')
    content={name:(source/name).read_bytes() for name in FILES}
    manifest=reviewed_manifest(content['manifest.json'])
    with zipfile.ZipFile(output,'x',compression=zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(FILES):
            item=zipfile.ZipInfo(name,date_time=(2026,1,1,0,0,0))
            item.create_system=3  # Stable Unix mode metadata on Windows too.
            item.compress_type=zipfile.ZIP_DEFLATED
            item.external_attr=0o100644<<16
            archive.writestr(item,content[name])
    return {'schema_version':1,'version':manifest['version'],'files':sorted(FILES),'sha256':sha256(output.read_bytes()).hexdigest()}


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('source')
    parser.add_argument('output')
    args=parser.parse_args()
    print(json.dumps(package(args.source,args.output)))
