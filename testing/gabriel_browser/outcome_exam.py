"""Evaluate the frozen outcome review without exposing answers to the team."""
import argparse
from pathlib import Path
from unittest.mock import patch

from . import outcome_review, loss_exam, platform_exam
from .blind_series import fingerprint


previous = loss_exam.seal


def seal(image):
    result = previous(image)
    for source in (__file__, outcome_review.__file__):
        result["files"][Path(source).name] = fingerprint(Path(source))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge88", "challenge89"])
    args = parser.parse_args()
    with patch.object(platform_exam, "platform_review", outcome_review), patch.object(platform_exam, "seal", seal):
        platform_exam.run(args.image, args.model, args.name)
