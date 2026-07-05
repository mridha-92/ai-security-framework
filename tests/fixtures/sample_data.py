SAMPLE_RESET_FLOW_RESPONSES = [
    {
        "step": "forgot_password",
        "request": {"method": "POST", "url": "/forgot", "data": {"email": "user@example.com"}},
        "response": {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": '{"message": "Reset link sent", "reset_token": "abc123def456"}'
        }
    },
    {
        "step": "reset_password",
        "request": {"method": "POST", "url": "/reset", "data": {"token": "abc123def456", "password": "NewPass123!"}},
        "response": {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": '{"message": "Password reset successful"}'
        }
    }
]

MFA_RESET_FLOW_RESPONSES = [
    {
        "step": "initiate",
        "request": {"method": "POST", "url": "/auth/reset", "data": {"email": "user@example.com"}},
        "response": {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": '{"requires_mfa": true, "session": "mfa_session_123"}'
        }
    },
    {
        "step": "verify_mfa",
        "request": {"method": "POST", "url": "/auth/mfa", "data": {"code": "123456", "session": "mfa_session_123"}},
        "response": {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": '{"verified": true, "reset_token": "reset_token_abc"}'
        }
    },
    {
        "step": "set_password",
        "request": {"method": "POST", "url": "/auth/change-password", "data": {"token": "reset_token_abc", "password": "NewPass123!"}},
        "response": {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": '{"message": "Password changed successfully"}'
        }
    }
]

OAUTH_FLOW_RESPONSES = [
    {
        "step": "authorize",
        "request": {"method": "GET", "url": "/oauth/authorize?client_id=app&redirect_uri=https://app.com/callback&response_type=code"},
        "response": {
            "status": 302,
            "headers": {"location": "https://login.example.com/auth?redirect=https://app.com/callback"},
            "body": ""
        }
    },
    {
        "step": "callback",
        "request": {"method": "GET", "url": "/oauth/callback?code=auth_code_xyz"},
        "response": {
            "status": 200,
            "headers": {"content-type": "application/json"},
            "body": '{"access_token": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.signature", "token_type": "Bearer"}'
        }
    }
]

VULNERABLE_RESPONSE_SIGNATURES = {
    "error_disclosure": {
        "status": 500,
        "headers": {},
        "body": "Traceback (most recent call last):\n  File \"/app/views.py\", line 42, in reset_password\n    user = User.query.filter_by(email=email).first()\nNameError: name 'email' is not defined"
    },
    "sql_error": {
        "status": 500,
        "headers": {},
        "body": "You have an error in your SQL syntax; check the manual that corresponds to your MySQL server version"
    },
    "rate_limited": {
        "status": 429,
        "headers": {"retry-after": "60"},
        "body": "Too many attempts. Please try again later."
    }
}

COMMON_AUTH_ENDPOINTS = [
    "/reset", "/forgot", "/forgot-password", "/reset-password",
    "/auth/reset", "/api/v1/reset", "/password-reset",
    "/recover", "/account/recover", "/login", "/register",
    "/api/auth/login", "/oauth/authorize", "/oauth/token",
    "/api/graphql", "/graphql",
]
