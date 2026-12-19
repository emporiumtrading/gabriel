"""Installer backup acceptance applies the restore archive bounds before success."""
import io
from pathlib import Path
import sys
import tarfile

import pytest

sys.path.insert(0,str(Path(__file__).parents[2]/'tooling'/'scripts'))
from gabriel_install import validate_backup_files
from gabriel_install import checked_stream
from hashlib import sha256


def backup(directory,entries):
    (directory/'database.dump').write_bytes(b'postgres-custom-dump')
    with tarfile.open(directory/'evidence.tar.gz','w:gz') as archive:
        for name,size in entries:
            member=tarfile.TarInfo(name);member.size=size
            archive.addfile(member,io.BytesIO(b'x'*size))


def test_backup_archive_accepts_the_restore_schema(tmp_path):
    backup(tmp_path,[('./'+'a'*32+'.gbe',29)])
    assert validate_backup_files(tmp_path)=={'evidence_objects':1,'expanded_bytes':29}


@pytest.mark.parametrize('entries',[
    [('../outside',32)],
    [('./'+'a'*32+'.gbe',28)],
    [('./'+'a'*32+'.gbe',32),('./'+'a'*32+'.gbe',32)],
])
def test_backup_archive_rejects_invalid_members_before_success(tmp_path,entries):
    backup(tmp_path,entries)
    with pytest.raises(ValueError): validate_backup_files(tmp_path)


def test_large_inventory_streams_beyond_small_installation_limits(tmp_path):
    entries=[(f'./{index:032x}.gbe',32768) for index in range(4097)]
    backup(tmp_path,entries)
    inventory=[]
    result=validate_backup_files(tmp_path,inventory=inventory)
    assert result==dict(evidence_objects=4097,expanded_bytes=4097*32768)
    assert inventory==[name[2:-4] for name,_ in entries]


def test_checked_restore_stream_cannot_change_after_verification(tmp_path):
    path=tmp_path/'database.dump'
    data=b'generated-dump'*100000
    expected=sha256(data).hexdigest()
    path.write_bytes(data)
    with checked_stream(path,expected) as checked:
        path.write_bytes(b'changed')
        assert checked.read()==data
    with pytest.raises(ValueError,match='backup_digest_mismatch'):
        with checked_stream(path,expected):
            pytest.fail('unverified input returned')
