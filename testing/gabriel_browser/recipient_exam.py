"""Evaluate the frozen recipient review without exposing answers to the team."""
import argparse
from pathlib import Path
from unittest.mock import patch

from . import closure_exam, closure_review, recipient_review, ownership_exam
from .blind_series import fingerprint


def seal(image):
    result = closure_exam.seal(image)
    for source in (__file__, closure_review.__file__, recipient_review.__file__):
        result["files"][Path(source).name] = fingerprint(Path(source))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge81", "challenge82"])
    args = parser.parse_args()
    with patch.object(ownership_exam, "ownership_review", recipient_review), patch.object(ownership_exam, "seal", seal):
        ownership_exam.run(args.image, args.model, args.name)
