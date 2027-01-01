"""Independent controls for release checks and containment ownership."""
import argparse
from pathlib import Path
from unittest.mock import patch

from . import attestation_exam, attestation_review, control_review, ownership_exam
from .blind_series import fingerprint


def seal(image):
    result = attestation_exam.seal(image)
    for source in (__file__, control_review.__file__, attestation_review.__file__):
        result["files"][Path(source).name] = fingerprint(Path(source))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge75", "challenge76"])
    args = parser.parse_args()
    with patch.object(ownership_exam, "ownership_review", control_review), patch.object(ownership_exam, "seal", seal):
        ownership_exam.run(args.image, args.model, args.name)
