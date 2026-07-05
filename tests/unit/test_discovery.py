import pytest
from src.discovery.endpoint_scanner import EndpointScanner
from src.discovery.parameter_analyzer import ParameterAnalyzer
from src.discovery.flow_mapper import FlowMapper
from src.core.state_machine import State


class TestEndpointScanner:
    def test_discover_empty_target(self):
        scanner = EndpointScanner()
        result = pytest.mark.asyncio(scanner.discover("http://nonexistent.local"))
        # Should handle gracefully

    def test_auth_patterns_defined(self):
        from src.discovery.endpoint_scanner import AUTH_ENDPOINT_PATTERNS
        assert len(AUTH_ENDPOINT_PATTERNS) > 0
        assert any("reset" in p for p in AUTH_ENDPOINT_PATTERNS)


class TestParameterAnalyzer:
    def test_extract_from_url(self):
        analyzer = ParameterAnalyzer()
        params = analyzer._extract_from_url("http://example.com/reset?email=test@test.com&token=abc123")
        names = [p["name"] for p in params]
        assert "email" in names
        assert "token" in names

    def test_infer_type_string(self):
        analyzer = ParameterAnalyzer()
        assert analyzer._infer_type("hello") == "string"

    def test_infer_type_integer(self):
        analyzer = ParameterAnalyzer()
        assert analyzer._infer_type("12345") == "integer"

    def test_infer_type_jwt(self):
        analyzer = ParameterAnalyzer()
        jwt = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.dozjgNqP3k2U4Lk0g"
        assert analyzer._infer_type(jwt) == "jwt"

    def test_infer_type_uuid(self):
        analyzer = ParameterAnalyzer()
        assert analyzer._infer_type("550e8400-e29b-41d4-a716-446655440000") == "uuid"

    def test_infer_type_base64(self):
        analyzer = ParameterAnalyzer()
        assert analyzer._infer_type("SGVsbG9Xb3JsZCE=") == "base64"

    def test_infer_type_float(self):
        analyzer = ParameterAnalyzer()
        assert analyzer._infer_type("3.14159") == "float"

    def test_extract_from_json(self):
        analyzer = ParameterAnalyzer()
        data = {"user": {"email": "test@test.com"}, "token": "abc"}
        params = analyzer._extract_from_json(data, "")
        names = [p["name"] for p in params]
        assert any("email" in n for n in names)
        assert any("token" in n for n in names)


class TestFlowMapper:
    def test_classify_flow_password_reset(self):
        mapper = FlowMapper()
        endpoints = [{"url": "http://example.com/reset"}]
        assert mapper._classify_flow(endpoints) == "password_reset"

    def test_classify_flow_oauth(self):
        mapper = FlowMapper()
        endpoints = [{"url": "http://example.com/oauth/authorize"}]
        assert mapper._classify_flow(endpoints) == "oauth_flow"

    def test_classify_flow_mfa(self):
        mapper = FlowMapper()
        endpoints = [{"url": "http://example.com/mfa/challenge"}]
        assert mapper._classify_flow(endpoints) == "mfa_reset"

    def test_setup_default_transitions(self):
        mapper = FlowMapper()
        sm = mapper.state_machine
        assert sm.can_transition("email_submitted")
        assert sm.can_transition("error_occurred")
        assert sm.can_transition("rate_limited")

    def test_assign_endpoint_roles(self):
        mapper = FlowMapper()
        endpoints = [
            {"url": "http://example.com/reset"},
            {"url": "http://example.com/verify"},
            {"url": "http://example.com/new-password"},
        ]
        roles = mapper._assign_endpoint_roles(endpoints)
        assert len(roles["initiation"]) == 1
        assert len(roles["verification"]) == 1
        assert len(roles["credential_update"]) == 1
