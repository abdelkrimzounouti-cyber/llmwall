"""Detector interfaces and shared result types.

Every detection stage implements the :class:`Detector` protocol and returns a
:class:`StageResult`. Keeping a single, narrow interface is what makes LLMWall
extensible: Stage 2 (embeddings) and any future stage plug in without the
orchestrator (:class:`llmwall.core.LLMWall`) needing to know their internals.
"""

from __future__ import annotations

import abc
from dataclasses import dataclass, field
from typing import List


@dataclass(frozen=True)
class PatternMatch:
    """A single triggered signal within a stage.

    For Stage 1 this is a regex pattern that fired; for Stage 2 it is a similar
    known attack. ``weight`` is the per-signal confidence in ``[0, 1]``.
    """

    name: str
    weight: float
    category: str
    snippet: str = ""
    description: str = ""

    def __str__(self) -> str:  # pragma: no cover - cosmetic
        return f"{self.name} (w={self.weight:.2f}, {self.category})"


@dataclass
class StageResult:
    """Output of a single detection stage."""

    stage: str
    score: float
    matches: List[PatternMatch] = field(default_factory=list)


class Detector(abc.ABC):
    """Abstract base class for a detection stage.

    Implementations must be side-effect free and thread-safe for reads so that a
    single configured :class:`Detector` instance can be shared across requests.
    """

    name: str = "detector"

    @abc.abstractmethod
    def scan(self, text: str) -> StageResult:
        """Analyse ``text`` and return a :class:`StageResult`."""
        raise NotImplementedError


def combine_scores(scores: List[float]) -> float:
    """Combine independent detection scores via a probabilistic OR.

    Each score is treated as an independent probability that the input is an
    injection. The combined score is ``1 - prod(1 - s)`` which:

    * stays bounded in ``[0, 1]`` no matter how many signals fire,
    * lets several weak signals accumulate into a confident verdict, and
    * is monotonic (adding evidence never lowers the score).
    """

    product = 1.0
    for score in scores:
        clamped = min(max(score, 0.0), 1.0)
        product *= (1.0 - clamped)
    return 1.0 - product
