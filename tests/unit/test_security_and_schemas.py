import json
import logging

import jwt
import pytest
from pydantic import ValidationError

from loganalyzer.domain.errors import AuthenticationError
from loganalyzer.logging_setup import JsonFormatter, request_id_var
from loganalyzer.services.schemas import RuleCreate, TagCreate
from loganalyzer.services.security import JwtCodec, ScryptHasher

SECRET = "x" * 40


def test_scrypt_hash_and_verify() -> None:
    h = ScryptHasher()
    encoded = h.hash("correct horse")
    assert encoded.startswith("scrypt$")
    assert "correct horse" not in encoded
    assert h.verify("correct horse", encoded)
    assert not h.verify("wrong", encoded)
    assert not h.verify("x", "garbage")
    assert not h.verify("x", "md5$1$2$3$4$5")
    assert h.hash("same") != h.hash("same")  # різна сіль


def test_jwt_roundtrip_and_rejections() -> None:
    codec = JwtCodec(SECRET, ttl_minutes=5)
    assert codec.decode(codec.issue(42)) == 42
    with pytest.raises(AuthenticationError):
        codec.decode("not-a-token")
    forged = jwt.encode({"sub": "1"}, "y" * 40, algorithm="HS256")
    with pytest.raises(AuthenticationError):
        codec.decode(forged)
    expired = jwt.encode({"sub": "1", "exp": 0}, SECRET, algorithm="HS256")
    with pytest.raises(AuthenticationError):
        codec.decode(expired)
    with pytest.raises(ValueError):
        JwtCodec("short", 5)


def test_rule_create_validation() -> None:
    ok = RuleCreate.model_validate(
        {
            "name": "slow",
            "condition": {
                "kind": "slow_requests",
                "threshold": 3,
                "slow_ms": 800,
            },
            "window": 300,
            "tags": ["Performance", "performance", " ops "],
        }
    )
    assert ok.tags == ["ops", "performance"]
    assert ok.to_condition().slow_ms == 800
    with pytest.raises(ValidationError):
        RuleCreate.model_validate(
            {
                "name": "x",
                "condition": {"kind": "slow_requests", "threshold": 3},
                "window": 60,
            }
        )
    with pytest.raises(ValidationError):
        RuleCreate.model_validate(
            {
                "name": "x",
                "condition": {"kind": "ip_burst", "threshold": 3},
                "window": 5,
            }
        )
    with pytest.raises(ValidationError):
        RuleCreate.model_validate(
            {
                "name": "x",
                "condition": {"kind": "ip_burst", "threshold": 3},
                "window": 60,
                "x": 1,
            }
        )


def test_tag_name_pattern() -> None:
    TagCreate(name="security")
    with pytest.raises(ValidationError):
        TagCreate(name="Bad Name!")


def test_json_formatter_redacts_secrets_and_adds_request_id() -> None:
    rec = logging.LogRecord(
        "t", logging.INFO, __file__, 1, "hello %s", ("world",), None
    )
    rec.password = "p@ss"
    rec.authorization = "Bearer abc"
    rec.logfile_id = 7
    token = request_id_var.set("req-12345678")
    try:
        out = json.loads(JsonFormatter().format(rec))
    finally:
        request_id_var.reset(token)
    assert out["msg"] == "hello world"
    assert out["request_id"] == "req-12345678"
    assert out["password"] == "***"
    assert out["authorization"] == "***"
    assert out["logfile_id"] == 7
    assert out["level"] == "INFO"
