"""Evaluate the frozen lead review without exposing answers to the team."""
import argparse
from pathlib import Path
from unittest.mock import patch

from . import lead_review, platform_exam
from .blind_series import fingerprint


previous = platform_exam.seal


def seal(image):
    result = previous(image)
    for source in (__file__, lead_review.__file__):
        result["files"][Path(source).name] = fingerprint(Path(source))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge85", "challenge86"])
    args = parser.parse_args()
    with patch.object(platform_exam, "platform_review", lead_review), patch.object(platform_exam, "seal", seal):
        platform_exam.run(args.image, args.model, args.name)
