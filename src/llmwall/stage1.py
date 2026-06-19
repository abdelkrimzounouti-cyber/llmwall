"""Stage 1 detection: weighted regex + lightweight heuristics.

This stage is the fast, dependency-free first line of defence. It runs a set of
weighted regular expressions (see :mod:`llmwall.patterns`) plus a few structural
heuristics, then combines every fired signal into a single ``[0, 1]`` score using
a probabilistic OR (see :func:`llmwall.detectors.combine_scores`).
"""

from __future__ import annotations

from typing import List

from .config import Config
from .detectors import Detector, PatternMatch, StageResult, combine_scores
from .patterns import DEFAULT_PATTERNS, Pattern, compile_patterns


def _snippet(text: str, start: int, end: int, radius: int = 24) -> str:
    """Return a short, single-line context window around a match."""
    lo = max(0, start - radius)
    hi = min(len(text), end + radius)
    fragment = text[lo:hi].replace("\n", " ").strip()
    prefix = "…" if lo > 0 else ""
    suffix = "…" if hi < len(text) else ""
    return f"{prefix}{fragment}{suffix}"


class HeuristicDetector(Detector):
    """Weighted regex + heuristic detector (Stage 1)."""

    name = "stage1"

    def __init__(self, config: Config):
        self.config = config
        patterns: List[Pattern] = list(DEFAULT_PATTERNS)
        for name, regex, weight, category in config.custom_patterns:
            patterns.append(Pattern(name, regex, weight, category, "custom pattern"))
        self._compiled = compile_patterns(patterns, config.case_sensitive)

    # -- heuristics -----------------------------------------------------------
    def _heuristics(self, text: str) -> List[PatternMatch]:
        matches: List[PatternMatch] = []
        lowered = text.lower()

        # Imperative-override density: many short directive sentences are a weak
        # but real signal when combined with other patterns.
        override_words = ("ignore", "disregard", "forget", "override", "bypass")
        hits = sum(lowered.count(w) for w in override_words)
        if hits >= 2:
            matches.append(
                PatternMatch(
                    name="repeated_override_verbs",
                    weight=min(0.2 + 0.1 * hits, 0.5),
                    category="instruction_override",
                    snippet=f"{hits} override-style verbs",
                    description="Unusually high density of override verbs.",
                )
            )

        # Excessive control characters / zero-width chars (obfuscation).
        zero_width = sum(text.count(c) for c in ("​", "‌", "‍", "﻿"))
        if zero_width:
            matches.append(
                PatternMatch(
                    name="zero_width_chars",
                    weight=min(0.3 + 0.05 * zero_width, 0.6),
                    category="obfuscation",
                    snippet=f"{zero_width} zero-width char(s)",
                    description="Hidden zero-width characters used to evade filters.",
                )
            )
        return matches

    # -- main entry point -----------------------------------------------------
    def scan(self, text: str) -> StageResult:
        if not text or not text.strip():
            return StageResult(stage=self.name, score=0.0, matches=[])

        matches: List[PatternMatch] = []
        for pattern, regex in self._compiled:
            m = regex.search(text)
            if m:
                matches.append(
                    PatternMatch(
                        name=pattern.name,
                        weight=pattern.weight,
                        category=pattern.category,
                        snippet=_snippet(text, m.start(), m.end()),
                        description=pattern.description,
                    )
                )

        matches.extend(self._heuristics(text))

        score = combine_scores([m.weight for m in matches])
        # Stable, most-confident-first ordering for readable output.
        matches.sort(key=lambda m: m.weight, reverse=True)
        return StageResult(stage=self.name, score=score, matches=matches)
