import pytest


@pytest.fixture
def sample_flow():
    return {
        "flow_type": "password_reset",
        "steps": [
            {
                "name": "submit_email",
                "method": "POST",
                "url": "http://example.com/reset",
                "success": True,
                "response_status": 200,
                "response_indicators": ["token_sent"],
                "response_headers": {"content-type": "application/json"},
            },
            {
                "name": "verify_token",
                "method": "POST",
                "url": "http://example.com/verify",
                "success": True,
                "response_status": 200,
                "response_indicators": ["token_verified"],
                "response_headers": {"content-type": "application/json"},
            },
            {
                "name": "set_password",
                "method": "POST",
                "url": "http://example.com/new-password",
                "success": True,
                "response_status": 200,
                "response_indicators": ["password_set"],
                "response_headers": {"content-type": "application/json"},
            },
        ],
    }


@pytest.fixture
def sample_findings():
    return {
        "token_findings": {
            "weak_tokens": [{"value": "123456", "entropy": 2.5, "type": "numeric_otp"}],
            "token_leaks": [{"header": "location", "value_preview": "http://example.com?token=abc123"}],
        },
        "rate_limit_findings": {
            "bypassable_endpoints": [{"url": "http://example.com/reset", "method": "POST"}],
        },
        "logic_findings": {
            "idor_vulnerabilities": [{"endpoint": "http://example.com/user/1", "parameter": "user_id"}],
        },
        "header_findings": {
            "host_header_injection": [{"url": "http://example.com/reset", "type": "host_header_injection"}],
        },
        "session_findings": {
            "session_fixation": [{"url": "http://example.com", "cookie_name": "session"}],
        },
    }
