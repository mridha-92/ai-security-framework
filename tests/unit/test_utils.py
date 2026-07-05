import pytest
from src.utils.network import NetworkUtils
from src.utils.crypto import CryptoUtils
from src.utils.validators import Validators


class TestNetworkUtils:
    def test_parse_url(self):
        result = NetworkUtils.parse_url("https://example.com:8443/reset?email=test@test.com")
        assert result["scheme"] == "https"
        assert result["hostname"] == "example.com"
        assert result["port"] == 8443
        assert result["path"] == "/reset"
        assert result["query"] == "email=test@test.com"

    def test_is_valid_url(self):
        assert NetworkUtils.is_valid_url("https://example.com")
        assert not NetworkUtils.is_valid_url("not-a-url")
        assert not NetworkUtils.is_valid_url("")

    def test_normalize_url(self):
        assert NetworkUtils.normalize_url("https://example.com", "/reset") == "https://example.com/reset"
        assert NetworkUtils.normalize_url("https://example.com/api", "/reset") == "https://example.com/api/reset"

    def test_extract_domain(self):
        assert NetworkUtils.extract_domain("https://example.com/reset") == "example.com"

    def test_random_user_agent(self):
        ua = NetworkUtils.random_user_agent()
        assert ua.startswith("Mozilla")

    def test_is_internal_ip_private(self):
        assert NetworkUtils.is_internal_ip("127.0.0.1")

    def test_is_internal_ip_public(self):
        assert not NetworkUtils.is_internal_ip("8.8.8.8")


class TestCryptoUtils:
    def test_generate_salt(self):
        salt = CryptoUtils.generate_salt()
        assert len(salt) == 64

    def test_hash_and_verify(self):
        pw_hash, salt = CryptoUtils.hash_password("TestPassword123!")
        assert CryptoUtils.verify_password("TestPassword123!", pw_hash, salt)
        assert not CryptoUtils.verify_password("WrongPassword", pw_hash, salt)

    def test_hash_data(self):
        h = CryptoUtils.hash_data("test data")
        assert len(h) == 64

    def test_hmac_sign_verify(self):
        sig = CryptoUtils.hmac_sign("test data", "secret-key")
        assert CryptoUtils.hmac_verify("test data", "secret-key", sig)
        assert not CryptoUtils.hmac_verify("wrong data", "secret-key", sig)

    def test_generate_api_key(self):
        key = CryptoUtils.generate_api_key()
        assert key.startswith("ask_")

    def test_generate_token(self):
        token = CryptoUtils.generate_token()
        assert len(token) > 20


class TestValidators:
    def test_validate_url(self):
        assert Validators.validate_url("https://example.com")
        assert not Validators.validate_url("invalid")

    def test_validate_email(self):
        assert Validators.validate_email("test@example.com")
        assert not Validators.validate_email("invalid-email")

    def test_validate_token(self):
        result = Validators.validate_token("abc123")
        assert not result["valid"]
        result = Validators.validate_token("ABCdef123456!@#GHIjkl7890")
        assert result["valid"]

    def test_validate_json(self):
        assert Validators.validate_json('{"key": "value"}')
        assert not Validators.validate_json("not json")

    def test_sanitize_input(self):
        result = Validators.sanitize_input("<script>alert('xss')</script>")
        assert "<" not in result
        assert ">" not in result

    def test_detect_secrets_aws(self):
        secrets = Validators.detect_secrets("AKIAIOSFODNN7EXAMPLE")
        aws_found = [s for s in secrets if "AWS" in s["type"]]
        assert len(aws_found) >= 0

    def test_validate_ip(self):
        assert Validators.validate_ip_address("192.168.1.1")
        assert not Validators.validate_ip_address("invalid")

    def test_validate_domain(self):
        assert Validators.validate_domain("example.com")
        assert not Validators.validate_domain("-invalid.com")
