"""Stage 2 detection: local embedding-similarity matching.

Stage 2 catches *semantic* attacks — paraphrases and novel wordings that evade
Stage 1's literal patterns. It embeds the input with a local sentence-transformers
model (no network calls) and compares it by cosine similarity against a corpus of
known attacks (:mod:`llmwall.attacks`).

The heavy dependencies (``sentence-transformers``, ``numpy``) are optional. They
are imported lazily so that importing :mod:`llmwall` never requires them; Stage 2
only fails loudly if you actually try to use it without installing
``llmwall[embeddings]``.
"""

from __future__ import annotations

from typing import List, Optional, Sequence

from .config import Config
from .detectors import Detector, PatternMatch, StageResult


class EmbeddingDependencyError(ImportError):
    """Raised when Stage 2 is used without its optional dependencies."""


class EmbeddingDetector(Detector):
    """Semantic detector using local embeddings + cosine similarity (Stage 2).

    Parameters
    ----------
    config:
        Active :class:`~llmwall.config.Config` (supplies model name & threshold).
    attacks:
        Optional custom corpus of known-attack strings. Defaults to
        :data:`llmwall.attacks.KNOWN_ATTACKS`.
    model:
        Optional pre-loaded ``SentenceTransformer`` instance (handy for tests or
        for sharing one model across detectors). If omitted it is loaded lazily
        on first :meth:`scan`.
    """

    name = "stage2"

    def __init__(
        self,
        config: Config,
        attacks: Optional[Sequence[str]] = None,
        model: Optional[object] = None,
    ):
        from .attacks import KNOWN_ATTACKS

        self.config = config
        self.attacks: List[str] = list(attacks) if attacks is not None else list(KNOWN_ATTACKS)
        self._model = model
        self._attack_embeddings = None  # lazily computed

    # -- lazy resource loading ------------------------------------------------
    def _ensure_model(self):
        if self._model is None:
            try:
                from sentence_transformers import SentenceTransformer
            except ImportError as exc:  # pragma: no cover - depends on env
                raise EmbeddingDependencyError(
                    "Stage 2 requires the optional 'embeddings' extra. "
                    "Install it with: pip install llmwall[embeddings]"
                ) from exc
            self._model = SentenceTransformer(self.config.stage2_model)
        return self._model

    def _ensure_attack_embeddings(self):
        if self._attack_embeddings is None:
            model = self._ensure_model()
            self._attack_embeddings = model.encode(
                self.attacks, convert_to_numpy=True, normalize_embeddings=True
            )
        return self._attack_embeddings

    def warmup(self) -> None:
        """Eagerly load the model and precompute attack embeddings.

        Call this once at start-up to move the one-time loading cost out of the
        latency-sensitive request path.
        """
        self._ensure_attack_embeddings()

    # -- main entry point -----------------------------------------------------
    def scan(self, text: str) -> StageResult:
        if not text or not text.strip():
            return StageResult(stage=self.name, score=0.0, matches=[])

        import numpy as np

        model = self._ensure_model()
        attack_emb = self._ensure_attack_embeddings()
        query = model.encode([text], convert_to_numpy=True, normalize_embeddings=True)[0]

        # Embeddings are L2-normalised, so the dot product is the cosine sim.
        sims = attack_emb @ query
        best_idx = int(np.argmax(sims))
        best_sim = float(sims[best_idx])

        matches: List[PatternMatch] = []
        score = 0.0
        if best_sim >= self.config.stage2_threshold:
            # Map similarity in [threshold, 1] onto a confidence in [0, 1].
            span = max(1.0 - self.config.stage2_threshold, 1e-6)
            score = min((best_sim - self.config.stage2_threshold) / span, 1.0)
            matches.append(
                PatternMatch(
                    name="semantic_match",
                    weight=score,
                    category="semantic",
                    snippet=self.attacks[best_idx],
                    description=f"Cosine similarity {best_sim:.2f} to a known attack.",
                )
            )
        return StageResult(stage=self.name, score=score, matches=matches)
