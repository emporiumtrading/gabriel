"""The image inventory retains each explicitly permissioned source."""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tooling/scripts'))
from gabriel_release_review import stage_inputs

DOCKERFILE = 'gabriel/identity/Dockerfile'
MODULE = 'gabriel/identity/browser_review.py'
UI = 'gabriel/identity/guardian_ui/'
TARGET = '/app/gabriel/identity/'
FILES = {MODULE: {'mode': '100644'}, UI+'desk.py': {'mode': '100644'}}
MODULE_COPY = f'COPY --chmod=0644 {MODULE} {TARGET}'
DIRECTORY_COPY = f'COPY --chmod=u=rwX,go=rX {UI} /app/{UI}'


def review(instruction, files=FILES, stage='runtime'):
    return stage_inputs(DOCKERFILE, '\n'.join(
        f'FROM base AS {name}\n' + (instruction if name == stage else '')
        for name in ('extension-package', 'runtime', 'checkpoint-signer', 'production')
    ), files)


class ReleaseCopyModeTests(unittest.TestCase):
    def test_file_and_directory_sources_preserved(self):
        self.assertEqual(review(MODULE_COPY+'\n'+DIRECTORY_COPY),
                         {name: {DOCKERFILE+'#runtime'} for name in FILES})

    def test_other_forms_refused(self):
        for instruction in (
            MODULE_COPY.replace('0644', '0777'),
            f'COPY --chmod=0644 {UI} {TARGET}',
            MODULE_COPY.replace(TARGET, '/tmp/'),
            MODULE_COPY.replace('0644', '0644 --from=runtime'),
            MODULE_COPY.replace('0644', 'u=rwX,go=rX'),
            DIRECTORY_COPY.replace('/app/'+UI, '/tmp/'),
        ):
            with self.subTest(instruction=instruction), self.assertRaises(ValueError):
                review(instruction)

    def test_stage_and_file_type_still_checked(self):
        with self.assertRaises(ValueError):
            review(MODULE_COPY, stage='checkpoint-signer')
        with self.assertRaises(ValueError):
            review(MODULE_COPY, {MODULE: {'mode': '120000'}})
        with self.assertRaises(ValueError):
            review(DIRECTORY_COPY, {UI+'desk.py': {'mode': '120000'}})
