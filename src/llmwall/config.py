"""Configuration objects for LLMWall.

The :class:`Config` dataclass centralises every tunable knob so that callers can
adjust thresholds, swap models, or register custom patterns without touching the
detection engine itself.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import List, Optional, Tuple


@dataclass
class Config:
    """Runtime configuration for :class:`llmwall.core.LLMWall`.

    Attributes
    ----------
    block_threshold:
        Final score (0.0-1.0) at or above which an input is considered an
        injection (``is_injection == True``) and the verdict becomes ``"block"``.
    flag_threshold:
        Score at or above which an input is flagged as *suspicious* (verdict
        ``"flag"``) without being hard-blocked. Must be ``<= block_threshold``.
    case_sensitive:
        If ``False`` (default) Stage 1 regex matching is case-insensitive.
    enable_stage2:
        Turn on the embedding-similarity detector. Requires the optional
        ``[embeddings]`` extra (``pip install llmwall[embeddings]``).
    stage2_model:
        Name of the local sentence-transformers model used by Stage 2.
    stage2_threshold:
        Minimum cosine similarity (0.0-1.0) against a known attack for Stage 2 to
        contribute signal. Similarities below this are ignored as noise.
    custom_patterns:
        Extra ``(name, regex, weight, category)`` tuples appended to the built-in
        Stage 1 pattern set. ``weight`` is a per-pattern confidence in ``[0, 1]``.
    """

    block_threshold: float = 0.5
    flag_threshold: float = 0.25
    case_sensitive: bool = False

    # Stage 2 (semantic / embeddings) -------------------------------------
    enable_stage2: bool = False
    stage2_model: str = "sentence-transformers/all-MiniLM-L6-v2"
    stage2_threshold: float = 0.65

    # Extensibility -------------------------------------------------------
    custom_patterns: List[Tuple[str, str, float, str]] = field(default_factory=list)

    def __post_init__(self) -> None:
        for name, value in (
            ("block_threshold", self.block_threshold),
            ("flag_threshold", self.flag_threshold),
            ("stage2_threshold", self.stage2_threshold),
        ):
            if not 0.0 <= value <= 1.0:
                raise ValueError(f"{name} must be in [0.0, 1.0], got {value!r}")
        if self.flag_threshold > self.block_threshold:
            raise ValueError(
                "flag_threshold must be <= block_threshold "
                f"({self.flag_threshold} > {self.block_threshold})"
            )
