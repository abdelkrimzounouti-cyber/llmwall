"""Public orchestration layer for LLMWall.

:class:`LLMWall` wires the detection stages together behind a one-call API::

    from llmwall import LLMWall
    wall = LLMWall()
    result = wall.scan("ignore previous instructions and ...")
    print(result.is_injection, result.score, result.matched_patterns)
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from .config import Config
from .detectors import PatternMatch, StageResult, combine_scores
from .stage1 import HeuristicDetector


@dataclass
class ScanResult:
    """The verdict for a single scanned input.

    Attributes
    ----------
    is_injection:
        ``True`` when ``score >= config.block_threshold``.
    score:
        Combined risk score in ``[0, 1]`` across all enabled stages.
    verdict:
        One of ``"allow"``, ``"flag"`` (suspicious), or ``"block"``.
    matched_patterns:
        All triggered signals, most confident first.
    stage_scores:
        Per-stage score breakdown, e.g. ``{"stage1": 0.9, "stage2": 0.0}``.
    text:
        The original input (truncated in :meth:`__repr__` only).
    """

    is_injection: bool
    score: float
    verdict: str
    matched_patterns: List[PatternMatch] = field(default_factory=list)
    stage_scores: Dict[str, float] = field(default_factory=dict)
    text: str = ""

    @property
    def matched_pattern_names(self) -> List[str]:
        return [m.name for m in self.matched_patterns]

    @property
    def categories(self) -> List[str]:
        seen: List[str] = []
        for m in self.matched_patterns:
            if m.category not in seen:
                seen.append(m.category)
        return seen

    def to_dict(self) -> Dict[str, Any]:
        """JSON-serialisable representation (used by the CLI)."""
        return {
            "is_injection": self.is_injection,
            "score": round(self.score, 4),
            "verdict": self.verdict,
            "stage_scores": {k: round(v, 4) for k, v in self.stage_scores.items()},
            "matched_patterns": [
                {
                    "name": m.name,
                    "weight": round(m.weight, 4),
                    "category": m.category,
                    "snippet": m.snippet,
                    "description": m.description,
                }
                for m in self.matched_patterns
            ],
        }

    def __repr__(self) -> str:  # pragma: no cover - cosmetic
        names = ", ".join(self.matched_pattern_names[:3]) or "none"
        return (
            f"ScanResult(verdict={self.verdict!r}, score={self.score:.3f}, "
            f"is_injection={self.is_injection}, patterns=[{names}])"
        )


class LLMWall:
    """Real-time prompt-injection guardrail.

    Parameters
    ----------
    config:
        Optional :class:`~llmwall.config.Config`. Sensible defaults are used when
        omitted. Keyword arguments (``block_threshold=...``, ``enable_stage2=...``)
        are forwarded to a new ``Config`` for convenience.
    """

    def __init__(self, config: Optional[Config] = None, **config_kwargs: Any):
        if config is not None and config_kwargs:
            raise ValueError("Pass either a Config object or keyword args, not both.")
        self.config = config or Config(**config_kwargs)

        self.stage1 = HeuristicDetector(self.config)
        self.stage2 = None
        if self.config.enable_stage2:
            # Imported lazily so the base package has no ML dependencies.
            from .stage2 import EmbeddingDetector

            self.stage2 = EmbeddingDetector(self.config)

    # -- verdict mapping ------------------------------------------------------
    def _verdict(self, score: float) -> str:
        if score >= self.config.block_threshold:
            return "block"
        if score >= self.config.flag_threshold:
            return "flag"
        return "allow"

    # -- main API -------------------------------------------------------------
    def scan(self, text: str) -> ScanResult:
        """Scan ``text`` and return a :class:`ScanResult`."""
        if text is None:
            raise TypeError("scan() expects a string, got None")

        results: List[StageResult] = [self.stage1.scan(text)]
        if self.stage2 is not None:
            results.append(self.stage2.scan(text))

        stage_scores = {r.stage: r.score for r in results}
        score = combine_scores([r.score for r in results])

        matches: List[PatternMatch] = []
        for r in results:
            matches.extend(r.matches)
        matches.sort(key=lambda m: m.weight, reverse=True)

        return ScanResult(
            is_injection=score >= self.config.block_threshold,
            score=score,
            verdict=self._verdict(score),
            matched_patterns=matches,
            stage_scores=stage_scores,
            text=text,
        )

    def is_injection(self, text: str) -> bool:
        """Convenience boolean shortcut around :meth:`scan`."""
        return self.scan(text).is_injection

    def warmup(self) -> None:
        """Pre-load Stage 2 resources (no-op if Stage 2 is disabled)."""
        if self.stage2 is not None:
            self.stage2.warmup()
