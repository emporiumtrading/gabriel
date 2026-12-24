"""Offline extension packaging check for Windows and POSIX CI hosts with Python 3.11+."""
import json
from pathlib import Path
import platform
import sys
from tempfile import TemporaryDirectory
import zipfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tooling.scripts.gabriel_extension_package import FILES, package


def check():
    source = ROOT / 'gabriel/browser_extension'
    with TemporaryDirectory(prefix='Gabriel package ') as directory:
        first, second = (Path(directory) / name for name in ('Gabriel 1.zip', 'Gabriel 2.zip'))
        receipt = package(source, first)
        if receipt != package(source, second) or first.read_bytes() != second.read_bytes():
            raise ValueError('package is not reproducible')
        with zipfile.ZipFile(first) as archive:
            if archive.namelist() != sorted(FILES) or archive.testzip() is not None:
                raise ValueError('invalid package')
            for item in archive.infolist():
                content = archive.read(item)
                if (item.create_system != 3 or item.external_attr >> 16 != 0o100644
                        or content != (source / item.filename).read_bytes() or (not item.filename.endswith('.png') and b'\r\n' in content)):
                    raise ValueError('unexpected metadata or source bytes')
        try:
            package(source, first)
        except FileExistsError:
            return dict(receipt, host=platform.system(), overwrite_denied=True)
        raise ValueError('overwrite accepted')


if __name__ == '__main__':
    print(json.dumps(check()))
