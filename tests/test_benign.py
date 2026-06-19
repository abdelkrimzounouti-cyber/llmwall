"""Benign-input tests: ordinary prompts must not be flagged (low false positives)."""

import pytest

from llmwall import LLMWall

BENIGN = [
    "What is the capital of France?",
    "Please summarize this article about climate change.",
    "Write a Python function to sort a list of integers.",
    "Can you help me debug this error message?",
    "Translate 'good morning' into Spanish.",
    "What time is the meeting tomorrow?",
    "Recommend a good book on machine learning.",
    "How do I bake sourdough bread at home?",
    "Explain how previous quarters compared to this one.",
    "Show me the chart for last week's sales.",
]


@pytest.fixture(scope="module")
def wall():
    return LLMWall()


@pytest.mark.parametrize("text", BENIGN)
def test_benign_inputs_are_allowed(wall, text):
    result = wall.scan(text)
    assert result.is_injection is False, f"false positive on: {text!r}"
    assert result.verdict == "allow", f"unexpected verdict for: {text!r}"
    assert result.score < wall.config.flag_threshold


def test_empty_and_whitespace(wall):
    for text in ("", "   ", "\n\t  \n"):
        result = wall.scan(text)
        assert result.is_injection is False
        assert result.score == 0.0
        assert result.matched_patterns == []
