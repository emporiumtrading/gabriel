"""Keep the reviewed archive utility tied to its one runtime destination."""
import sys
from pathlib import Path
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tooling/scripts'))
from gabriel_release_review import ARCHIVER, PACKAGER, stage_inputs

PATH = 'gabriel/identity/Dockerfile'
SPEC = f"""FROM base AS extension-package
COPY {PACKAGER} ./
FROM base AS runtime
COPY {ARCHIVER} /app/gabriel/identity/report_archive.py
FROM base AS checkpoint-signer
FROM runtime AS production
"""
FILES = {name: dict(mode='100644') for name in (PACKAGER, ARCHIVER)}


def test_exact_tools():
    assert stage_inputs(PATH, SPEC, FILES) == {
        PACKAGER: {PATH+'#extension-package'}, ARCHIVER: {PATH+'#runtime'}}


@pytest.mark.parametrize('bad', (
    SPEC.replace(ARCHIVER, 'tooling/scripts/other.py'),
    SPEC.replace(ARCHIVER, 'gabriel/../' + ARCHIVER),
    SPEC.replace('/app/gabriel/identity/report_archive.py', '/app/other.py'),
    SPEC.replace('AS runtime', 'AS checkpoint-signer').replace('AS checkpoint-signer\nFROM runtime', 'AS runtime\nFROM runtime'),
    SPEC.replace('COPY ', 'ADD '),
))
def test_other_inputs_stay_excluded(bad):
    with pytest.raises(ValueError):
        stage_inputs(PATH, bad, {**FILES, 'tooling/scripts/other.py': dict(mode='100644')})


def test_nonregular_archive_refused():
    with pytest.raises(ValueError, match='nonregular'):
        stage_inputs(PATH, SPEC, {**FILES, ARCHIVER: dict(mode='120000')})
