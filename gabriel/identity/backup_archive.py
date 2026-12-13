"""Shared, bounded reader for the installer's flat encrypted object archive."""
from gzip import GzipFile
import re
import tarfile
import zlib

MAX_BACKUP_BYTES = 2 * 1024**3
MAX_EVIDENCE_OBJECTS = 32768
MAX_OBJECT_BYTES = 128 * 1024 + 28
MEMBER = re.compile(r'\./([0-9a-f]{32})\.gbe')


class _Input:
    def __init__(self, stream):
        self.stream = stream
        self.remaining = MAX_BACKUP_BYTES

    def read(self, size):
        block = self.stream.read(min(size, self.remaining + 1))
        self.remaining -= len(block)
        if self.remaining < 0:
            raise ValueError('compressed_backup_limit')
        return block


def evidence_inventory(stream, *, stage=None):
    """Check a member before reading its data, including extension headers.

    The producer needs only short regular files and a root directory. Reading
    flat headers avoids allocating tar extension bodies or expanding sparse data.
    """
    objects = set()
    expanded = 0
    root_seen = False
    try:
        with GzipFile(fileobj=_Input(stream), mode='rb') as archive:
            while True:
                header = archive.read(512)
                if header == bytes(512):
                    if archive.read(512) != bytes(512):
                        raise ValueError('truncated_evidence_archive')
                    # Read through the gzip trailer so a bad CRC cannot be
                    # mistaken for a valid archive after a complete last file.
                    tail = archive.read(65537)
                    if len(tail)>65536 or any(tail):
                        raise ValueError('invalid_archive_tail')
                    break
                member = tarfile.TarInfo.frombuf(header, 'utf-8', 'strict')
                if member.name == '.' and member.isdir() and member.size == 0 and not root_seen:
                    root_seen = True
                    continue
                match = MEMBER.fullmatch(member.name)
                if (member.type not in (tarfile.REGTYPE, tarfile.AREGTYPE) or not match
                        or match[1] in objects or not 29 <= member.size <= MAX_OBJECT_BYTES
                        or len(objects) >= MAX_EVIDENCE_OBJECTS):
                    raise ValueError('invalid_evidence_archive')
                expanded += member.size
                if expanded > MAX_BACKUP_BYTES:
                    raise ValueError('expanded_backup_limit')
                objects.add(match[1])
                body = archive.read(member.size)
                padding = (-member.size) % 512
                if len(body) != member.size or archive.read(padding) != bytes(padding):
                    raise ValueError('truncated_object')
                if stage is not None:
                    stage(match[1] + '.gbe', body)
    except (tarfile.TarError, EOFError, zlib.error, UnicodeError, OSError) as error:
        raise ValueError('invalid_or_unreadable_evidence_archive') from error
    return sorted(objects), expanded
