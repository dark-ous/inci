import time

import pytest

from inci.redact import Redactor


@pytest.mark.parametrize(
    "text,leak",
    [
        ("postgres://app:hunter2pw@db/shop", "hunter2pw"),
        ("Authorization: Bearer abcdef123456", "abcdef123456"),
        ('{"password": "two words", "id": 1}', "two words"),
        ("DB_PASSWORD=swordfish retry=1", "swordfish"),
        ("STRIPE_SECRET_KEY='abc def'", "abc def"),
        ("using sk-ant-REDACTED", "abcdefghijklmnop"),
        ("jwt eyJhbGciOi.eyJzdWIi.c2ln", "eyJzdWIi"),
        ("user jane.doe@example.com failed", "jane.doe"),
        ("-----BEGIN RSA PRIVATE KEY-----\nMIIabc\n-----END RSA PRIVATE KEY-----", "MIIabc"),
    ],
)
def test_masks_secrets(text, leak):
    assert leak not in Redactor()(text)


def test_masks_own_credentials_and_keeps_context():
    redact = Redactor(["my-odd-credential"])
    assert redact("key my-odd-credential in app.py line 42") == "key [REDACTED] in app.py line 42"


def test_leaves_ordinary_errors_alone():
    line = "sqlite3.OperationalError: no such table: orders"
    assert Redactor()(line) == line


@pytest.mark.parametrize("unit", ["x", "a-", "token", "a.b@", "://a:", "eyJ.", " ", "password= "])
def test_huge_lines_are_fast(unit):
    text = unit * (200_000 // len(unit))
    started = time.perf_counter()
    Redactor()(text)
    assert time.perf_counter() - started < 2
