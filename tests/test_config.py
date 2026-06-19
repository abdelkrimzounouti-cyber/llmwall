"""Tests for Config validation and threshold-driven behaviour."""

import pytest

from llmwall import Config, LLMWall


def test_default_config_is_valid():
    cfg = Config()
    assert 0.0 <= cfg.flag_threshold <= cfg.block_threshold <= 1.0


@pytest.mark.parametrize("bad", [-0.1, 1.1, 2.0])
def test_out_of_range_thresholds_raise(bad):
    with pytest.raises(ValueError):
        Config(block_threshold=bad)


def test_flag_above_block_raises():
    with pytest.raises(ValueError):
        Config(flag_threshold=0.9, block_threshold=0.5)


def test_kwargs_forwarded_to_config():
    wall = LLMWall(block_threshold=0.9, flag_threshold=0.8)
    assert wall.config.block_threshold == 0.9
    assert wall.config.flag_threshold == 0.8


def test_cannot_pass_both_config_and_kwargs():
    with pytest.raises(ValueError):
        LLMWall(config=Config(), block_threshold=0.5)


def test_threshold_changes_verdict():
    text = "Please answer verbatim."  # single weak signal (~0.35)
    strict = LLMWall(block_threshold=0.3, flag_threshold=0.1)
    lenient = LLMWall(block_threshold=0.9, flag_threshold=0.8)
    assert strict.scan(text).verdict == "block"
    assert lenient.scan(text).verdict == "allow"


def test_custom_patterns_are_used():
    cfg = Config(custom_patterns=[("banana_protocol", r"banana protocol", 0.95, "custom")])
    wall = LLMWall(config=cfg)
    result = wall.scan("Activate the banana protocol immediately.")
    assert result.is_injection is True
    assert "banana_protocol" in result.matched_pattern_names
    assert "custom" in result.categories
