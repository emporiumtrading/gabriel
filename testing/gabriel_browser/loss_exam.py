"""Evaluate the frozen scope review without exposing answers to the team."""
import argparse
from pathlib import Path
from unittest.mock import patch

from . import bounded_loss, lead_exam, platform_exam
from .blind_series import fingerprint


previous = lead_exam.seal


def seal(image):
    result = previous(image)
    for source in (__file__, bounded_loss.__file__):
        result["files"][Path(source).name] = fingerprint(Path(source))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge87"])
    args = parser.parse_args()
    with patch.object(platform_exam, "platform_review", bounded_loss), patch.object(platform_exam, "seal", seal):
        platform_exam.run(args.image, args.model, args.name)
