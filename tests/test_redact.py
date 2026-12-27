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
        ("Set session=abc123 for user 7", "abc123"),
        ('{"session": "two words"}', "two words"),
        ("session: 8f14e45fceea167a", "8f14e45fceea167a"),
        ("PHPSESSID=q1w2e3; path=/", "q1w2e3"),
        ("session_id: 8f3a", "8f3a"),
        ("csrf=swordfish", "swordfish"),
        ("XSRF-TOKEN=swordfish", "swordfish"),
        ("SENTRY_DSN=https://publickey@o1.ingest.sentry.io/1", "publickey"),
        ("dsn=app:hunter2pw@tcp(db:3306)/shop", "hunter2pw"),
        ('dsn: "host=db user=app password=hunter2pw"', "hunter2pw"),
        ("connection_string=Server=db;User Id=sa;Password=hunter2pw;Encrypt=no", "Id=sa"),
        ('"connectionString": "Server=db;Password=hunter2pw"', "Server=db"),
        ("private_key=MIIabc", "MIIabc"),
        (r'{"private_key": "abc\"MIIabc"}', "MIIabc"),
        ("webhook_url=https://hooks.example/T0/B0", "T0/B0"),
        ("webhook: https://hooks.example/T0/B0", "T0/B0"),
        ("posting to https://hooks.slack.com/services/T0/B0/x", "T0/B0"),
        ('{"Authorization": "Token abc123"}', "abc123"),
        ('{"Authorization": ["Token abc123"]}', "abc123"),
        (r'"{\"Authorization\": \"Token abc123\"}"', "abc123"),
        ("[(b'authorization', b'Token abc123')]", "abc123"),
        ("Authorization: Token abc123", "abc123"),
        ("Authorization: Bearer abcdef123456", "abcdef"),
        ("Authorization: Digest username=jane, response=c0ffee", "c0ffee"),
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


@pytest.mark.parametrize(
    "text",
    [
        "SessionError: database locked",
        "session = requests.Session()",
        "with Client(session=make_session(1)) as client:",
        "session = db.session",
        "if session==expected:",
        "CSRF: token missing",
        "webhook: delivered",
        "needs authorization, retrying",
    ],
)
def test_everyday_words_and_code_stay_readable(text):
    assert Redactor()(text) == text


@pytest.mark.parametrize(
    "number",
    [
        "4222222222222",  # 13 digits
        "378282246310005",
        "3782 822463 10005",
        "4111111111111111",
        "4111 1111 1111 1111",
        "5555-5555-5555-4444",
        "6304000000000000000",  # 19 digits
    ],
)
def test_masks_card_numbers(number):
    assert Redactor()(f"paid with {number}, ok") == "paid with [REDACTED], ok"
    assert Redactor()(f"{number} 123") == "[REDACTED] 123"


@pytest.mark.parametrize(
    "number",
    [
        "4111111111111112",  # fails the checksum
        "411111111111",  # 12 digits
        "41111111111111111111",  # 20 digits
        "1700000000000",  # a time in milliseconds
        "0.4111111111111111",
        "2026-12-27 10:52:33",
    ],
)
def test_leaves_other_numbers_alone(number):
    assert Redactor()(f"at {number} ok") == f"at {number} ok"


@pytest.mark.parametrize("end", ["", "(", '"'])
@pytest.mark.parametrize(
    "unit",
    ["x", "a-", "token", "a.b@", "://a:", "eyJ.", " ", "password= ", "session=", "session: a1",
     "dsn=a b=", "authorization=a,b=", "'authorization',b", 'password=\\"', "4111 ", "41"],
)  # fmt: skip
def test_huge_lines_are_fast(unit, end):
    text = unit * (200_000 // len(unit)) + end
    started = time.perf_counter()
    Redactor()(text)
    assert time.perf_counter() - started < 2
