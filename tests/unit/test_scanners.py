import pytest
from src.scanners.token_analyzer import TokenAnalyzer
from src.scanners.rate_limiter import RateLimiter
from src.scanners.logic_tester import LogicTester
from src.scanners.header_injector import HeaderInjector
from src.scanners.session_handler import SessionHandler
from src.ai.pattern_recognizer import PatternRecognizer


class TestTokenAnalyzer:
    def test_calculate_entropy_high(self):
        analyzer = TokenAnalyzer()
        entropy = analyzer._calculate_entropy("a1b2c3d4e5f6g7h8")
        assert entropy > 3.0

    def test_calculate_entropy_low(self):
        analyzer = TokenAnalyzer()
        entropy = analyzer._calculate_entropy("aaaaaaa")
        assert entropy < 2.0

    def test_decode_jwt_valid(self):
        analyzer = TokenAnalyzer()
        import base64, json
        header = base64.urlsafe_b64encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        payload = base64.urlsafe_b64encode(json.dumps({"sub": "123", "exp": 9999999999}).encode()).rstrip(b"=").decode()
        sig = base64.urlsafe_b64encode(b"signature").rstrip(b"=").decode()
        token = f"{header}.{payload}.{sig}"
        result = analyzer._decode_jwt(token)
        assert result["algorithm"] == "RS256"
        assert len(result["issues"]) == 0

    def test_decode_jwt_none_alg(self):
        analyzer = TokenAnalyzer()
        import base64, json
        header = base64.urlsafe_b64encode(json.dumps({"alg": "none", "typ": "JWT"}).encode()).rstrip(b"=").decode()
        payload = base64.urlsafe_b64encode(json.dumps({"sub": "admin"}).encode()).rstrip(b"=").decode()
        token = f"{header}.{payload}."
        result = analyzer._decode_jwt(token)
        assert "none" in str(result["issues"]).lower()

    def test_extract_tokens(self):
        analyzer = TokenAnalyzer()
        flow = {"data": "eyJhbGciOiJIUzI1NiJ9.dGVzdA.signature"}
        import asyncio, json
        result = asyncio.run(analyzer._extract_tokens_from_flow(json.dumps(flow)))
        assert len(result["tokens_found"]) > 0


class TestPatternRecognizer:
    def test_sql_injection_pattern(self):
        pr = PatternRecognizer()
        assert pr.patterns["sql_injection"].search("SELECT * FROM users")

    def test_email_pattern(self):
        pr = PatternRecognizer()
        assert pr.patterns["email_address"].search("user@example.com")

    def test_jwt_pattern(self):
        pr = PatternRecognizer()
        assert pr.patterns["jwt_token"].search("eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjMifQ.token")

    def test_cve_pattern(self):
        pr = PatternRecognizer()
        assert pr.patterns["cve_pattern"].search("CVE-2024-12345")


class TestSessionHandler:
    def test_estimate_entropy(self):
        sh = SessionHandler()
        assert sh._estimate_entropy("abc12345") > 2.0
        assert sh._estimate_entropy("aaaaaaa") < 2.0
