"""Freeze and run new follow-ups without changing the older assessment."""
import argparse
from pathlib import Path
from unittest.mock import patch

from . import authorization_review, integrity_exam, integrity_review
from .blind_series import fingerprint

original = integrity_exam.seal


def seal(image):
    result = original(image)
    for source in (__file__, integrity_review.__file__, authorization_review.__file__):
        result["files"][Path(source).name] = fingerprint(Path(source))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge68", "challenge69"])
    args = parser.parse_args()
    with (patch.object(integrity_exam, "integrity_review", authorization_review),
          patch.object(integrity_exam, "seal", seal)):
        integrity_exam.run(args.image, args.model, args.name)
