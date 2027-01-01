"""Keep the reviewed Alpine pin record aligned with the Gabriel Dockerfiles."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'tooling/scripts'))
from gabriel_alpine_pins import RECORD, dockerfile_pins, review


def test_reviewed_record_matches_dockerfiles():
    report = review(RECORD)
    assert report['images']['gabriel/identity/Dockerfile']['amd64']['sqlite-libs'] == '3.54.1-r2'
    assert report['images']['gabriel/identity/Dockerfile']['arm64']['sqlite-libs'] == '3.54.1-r2'
    assert report['images']['gabriel/hermes/Dockerfile']['shared']['musl-dev'] == '1.2.6-r5'


def test_identity_and_hermes_pins_are_architecture_complete():
    identity = dockerfile_pins('gabriel/identity/Dockerfile')
    hermes = dockerfile_pins('gabriel/hermes/Dockerfile')
    assert identity['amd64'] == identity['arm64']
    assert hermes['amd64'] == hermes['arm64']
