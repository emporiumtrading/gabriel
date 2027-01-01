"""Fresh evaluations with identical candidate and evidence policy across packs."""
import argparse
from pathlib import Path
from unittest.mock import patch

from gabriel.identity import ownership_context
from . import attestation_review, ownership_exam, ownership_review
from .blind_series import fingerprint

original = ownership_exam.seal


def seal(image):
    result = original(image)
    for source in (__file__, ownership_context.__file__, attestation_review.__file__, ownership_review.__file__):
        result["files"][Path(source).name] = fingerprint(Path(source))
    return result


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("image")
    parser.add_argument("model", type=Path)
    parser.add_argument("name", choices=["challenge73", "challenge74"])
    args = parser.parse_args()
    with patch.object(ownership_exam, "ownership_review", attestation_review), patch.object(ownership_exam, "seal", seal):
        ownership_exam.run(args.image, args.model, args.name)
