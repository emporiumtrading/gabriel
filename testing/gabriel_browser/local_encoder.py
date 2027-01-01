"""Deterministic local sentence vectors when the Apple encoder is unavailable."""
from hashlib import blake2b
import re

import numpy as np

from .context_review import signals

DIM = 512
TOKEN = re.compile(r"[a-z0-9']+")


def vector(text):
    values = np.zeros(DIM, dtype=np.float64)
    words = TOKEN.findall(text.casefold())
    grams = words + [left + "_" + right for left, right in zip(words, words[1:])]
    compact = re.sub(r"\s+", " ", text.casefold())
    grams.extend(compact[i:i + 4] for i in range(max(0, len(compact) - 3)))
    grams.extend("#" + concept for concept in signals(text))
    for gram in grams:
        digest = blake2b(gram.encode(), digest_size=8).digest()
        index = int.from_bytes(digest[:4], "little") % DIM
        values[index] += 1.0 if digest[4] & 1 else -1.0
    length = np.linalg.norm(values)
    return values / length if length else values


def encode(samples):
    matrix = np.zeros((len(samples), 2, DIM), dtype=np.float64)
    for i, (_, rows, *_) in enumerate(samples):
        if len(rows) != 2:
            raise ValueError("Each case needs two observations")
        for j, (_, text) in enumerate(rows):
            matrix[i, j] = vector(text)
    return matrix
