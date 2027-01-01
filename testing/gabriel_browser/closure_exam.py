"""Cross-sector assessment. The build stays frozen for both writers."""
import argparse
from pathlib import Path
from unittest.mock import patch

from . import grant_exam, closure_review, ownership_exam
from .blind_series import fingerprint


def seal(image):
    result = grant_exam.seal(image)
    for source in (__file__, closure_review.__file__):
        result["files"][Path(source).name] = fingerprint(Path(source))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge79", "challenge80"])
    args = parser.parse_args()
    with patch.object(ownership_exam, "ownership_review", closure_review), patch.object(ownership_exam, "seal", seal):
        ownership_exam.run(args.image, args.model, args.name)
