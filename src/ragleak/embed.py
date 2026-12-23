"""A deterministic, dependency-free text embedder.

It hashes words and word pairs into a fixed-size vector. It is not a
semantic model; it exists so the built-in targets and tests need no model
download. Identical texts get identical vectors, and texts sharing words
get similar ones, which is all the canary queries need.
"""

from __future__ import annotations

import hashlib
import math
import re

_WORD = re.compile(r"[\w-]+", re.UNICODE)


class HashEmbedder:
    def __init__(self, dim: int = 256):
        self.dim = dim

    def _features(self, text: str) -> list[str]:
        words = _WORD.findall(text.lower())
        return words + [f"{a} {b}" for a, b in zip(words, words[1:], strict=False)]

    def embed(self, text: str) -> list[float]:
        vec = [0.0] * self.dim
        for feat in self._features(text):
            digest = hashlib.blake2b(feat.encode("utf-8"), digest_size=8).digest()
            index = int.from_bytes(digest[:4], "little") % self.dim
            sign = 1.0 if digest[4] & 1 else -1.0
            vec[index] += sign
        norm = math.sqrt(sum(v * v for v in vec))
        if norm == 0:
            return vec
        return [v / norm for v in vec]

    __call__ = embed


def cosine(a: list[float], b: list[float]) -> float:
    return sum(x * y for x, y in zip(a, b, strict=True))
