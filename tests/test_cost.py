from datetime import date

import pytest

from inci.config import BACKUP_MODELS, DEFAULT_MODELS
from inci.llm import estimate_cost
from inci.llm.cost import _ALIASES, _LAUNCH, _LONG_PROMPT, PRICES, normalize

MILLION = 1_000_000


def test_each_kind_of_token_has_its_price():
    assert estimate_cost("claude-opus-5-6", MILLION) == pytest.approx(4)
    assert estimate_cost("claude-opus-5-6", 0, MILLION) == pytest.approx(20)
    assert estimate_cost("claude-opus-5-6", 0, 0, MILLION) == pytest.approx(5)
    assert estimate_cost("claude-opus-5-6", 0, 0, 0, MILLION) == pytest.approx(0.2)
    total = estimate_cost("claude-opus-5-6", 1000, 500, 2000, 10_000)
    assert total == pytest.approx(0.004 + 0.01 + 0.01 + 0.002)


@pytest.mark.parametrize("model", ["", "gpt-9", "gemini-9-ultra", "claude-opus-9", "claude"])
def test_unknown_models_are_unpriced_not_free(model):
    assert estimate_cost(model, 1000, 1000) is None


def test_no_tokens_cost_nothing():
    assert estimate_cost("claude-opus-5-6") == 0


@pytest.mark.parametrize(
    "name,expected",
    [
        ("claude-haiku-4-5-20251001", "claude-haiku-4-5"),
        ("claude-opus-4-5@20251101", "claude-opus-4-5"),
        ("us.anthropic.claude-opus-4-5-20251101-v1:0", "claude-opus-4-5"),
        ("anthropic/claude-opus-5.6", "claude-opus-5-6"),
        ("claude-opus-4-0", "claude-opus-4"),
        ("claude-sonnet-4-20250514", "claude-sonnet-4"),
        (" Claude-Sonnet-5-6-latest ", "claude-sonnet-5-6"),
        ("models/gemini-3-flash-preview", "gemini-3-flash"),
        ("gemini-2.5-flash-preview-09-2025", "gemini-2.5-flash"),
        ("gemini-3.8-flash-001", "gemini-3.8-flash"),
        ("gemini-3.5-flash", "gemini-3.6-flash"),
    ],
)
def test_names_are_normalized(name, expected):
    assert normalize(name) == expected and expected in PRICES


def test_a_variant_does_not_get_the_price_of_its_base():
    assert estimate_cost("gemini-3.8-flash-tts", 1) is None
    assert estimate_cost("gemini-3.5-flash-lite-tts", 1) is None


def test_flash_lite_is_not_priced_like_flash():
    tokens = (MILLION, MILLION, 0, MILLION)
    assert estimate_cost("gemini-3.5-flash-lite", *tokens) == pytest.approx(0.3 + 2.5 + 0.03)


def test_long_prompts_count_cached_tokens():
    assert estimate_cost("claude-haiku-5-5", 100_000) == pytest.approx(0.01)
    assert estimate_cost("claude-haiku-5-5", 1, 0, 0, 100_000) == pytest.approx(0.005, rel=1e-3)


def test_launch_prices_end():
    before, after = date(2026, 12, 31), date(2027, 1, 1)
    assert estimate_cost("gemini-3.8-flash", MILLION, day=before) == pytest.approx(0.75)
    assert estimate_cost("gemini-3.8-flash", MILLION, day=after) == pytest.approx(1.5)


def test_the_tables_agree():
    assert {*_LONG_PROMPT, *_LAUNCH, *_ALIASES.values()} <= set(PRICES)
    assert all(normalize(name) == name for name in PRICES)
    assert all(estimate_cost(name, 1, 1, 1, 1) > 0 for name in PRICES)
    assert all(price.cache_read < price.input < price.output for price in PRICES.values())
    models = [*DEFAULT_MODELS.values(), *BACKUP_MODELS.values()]
    assert all(estimate_cost(model, 1) for model in models)
