import asyncio
import json
import logging
import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import parse_qs, urlparse

import httpx

logger = logging.getLogger(__name__)

COMMON_PARAMETERS = [
    "email", "username", "user", "user_id", "uid", "id",
    "token", "reset_token", "auth_token", "access_token",
    "password", "new_password", "confirm_password", "old_password",
    "code", "otp", "pin", "verification_code", "mfa_code",
    "secret", "key", "apikey", "api_key",
    "session", "session_id", "sid",
    "redirect", "redirect_uri", "callback", "next",
    "step", "stage", "flow", "purpose",
    "phone", "mobile", "phone_number",
]

INJECTION_PATTERNS = {
    "sql": [r"'.*\bOR\b", r"'\s*--", r"UNION\b", r"SELECT\b.*\bFROM\b"],
    "nosql": [r"\$ne", r"\$gt", r"\$where", r"\$regex", r"\$nin"],
    "ldap": [r"\*\(|\)\*", r"\badmin\b.*\*"],
    "command": [r";\s*\w+", r"\|\s*\w+", r"`.*`"],
    "template": [r"\$\{.*\}", r"\{\{.*\}\}", r"<%.*%>"],
}


class ParameterAnalyzer:
    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout
        self.client = httpx.AsyncClient(timeout=timeout, verify=False)

    async def analyze(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
        url = endpoint.get("url", "")
        method = endpoint.get("method", "GET")
        logger.debug(f"Analyzing parameters for {url}")
        tasks = [
            self._extract_from_url(url),
            self._extract_from_response(url, method),
            self._extract_from_schema(endpoint),
            self._fuzz_parameters(url),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        combined: List[Dict[str, Any]] = []
        seen: Set[str] = set()
        for result in results:
            if isinstance(result, list):
                for param in result:
                    if param["name"] not in seen:
                        seen.add(param["name"])
                        combined.append(param)
        return combined

    def _extract_from_url(self, url: str) -> List[Dict[str, Any]]:
        params = []
        parsed = urlparse(url)
        query_params = parse_qs(parsed.query)
        for name, values in query_params.items():
            params.append({
                "name": name,
                "source": "url_query",
                "type": self._infer_type(values[0]),
                "required": False,
                "injection_points": [],
                "example_value": values[0],
            })
        path_segments = [s for s in parsed.path.split("/") if s]
        for segment in path_segments:
            if any(p in segment.lower() for p in COMMON_PARAMETERS):
                params.append({
                    "name": segment,
                    "source": "url_path",
                    "type": "path",
                    "required": True,
                    "injection_points": [],
                    "example_value": segment,
                })
        return params

    def _infer_type(self, value: str) -> str:
        if re.match(r'^\d+$', value):
            return "integer"
        if re.match(r'^\d+\.\d+$', value):
            return "float"
        if re.match(r'^[{\[]', value):
            return "json"
        if re.match(r'^[a-f0-9]{32}$', value, re.I):
            return "md5_hash"
        if re.match(r'^[a-f0-9]{40}$', value, re.I):
            return "sha1_hash"
        if re.match(r'^[a-f0-9]{64}$', value, re.I):
            return "sha256_hash"
        if re.match(r'^eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+$', value):
            return "jwt"
        if re.match(r'^[a-f0-9-]{36}$', value, re.I):
            return "uuid"
        if re.match(r'^[A-Za-z0-9+/=]{10,}$', value):
            return "base64"
        return "string"

    async def _extract_from_response(self, url: str, method: str) -> List[Dict[str, Any]]:
        params = []
        try:
            resp = await self.client.request(method, url)
            content_type = resp.headers.get("content-type", "")
            if "json" in content_type:
                try:
                    data = resp.json()
                    params.extend(self._extract_from_json(data, ""))
                except (ValueError, TypeError):
                    pass
            elif "html" in content_type:
                text = resp.text
                hidden = re.findall(r'<input[^>]*type=["\']hidden["\'][^>]*>', text)
                for inp in hidden:
                    name = re.search(r'name=["\']([^"\']+)', inp)
                    value = re.search(r'value=["\']([^"\']*)', inp)
                    if name:
                        params.append({
                            "name": name.group(1),
                            "source": "hidden_form_field",
                            "type": self._infer_type(value.group(1) if value else ""),
                            "required": True,
                            "injection_points": [],
                            "example_value": value.group(1) if value else "",
                        })
                json_blocks = re.findall(r'<script[^>]*type=["\']application/json["\'][^>]*>(.*?)</script>', text, re.DOTALL)
                for block in json_blocks:
                    try:
                        data = json.loads(block)
                        params.extend(self._extract_from_json(data, ""))
                    except (ValueError, TypeError):
                        pass
        except Exception as e:
            logger.debug(f"Response extraction error: {e}")
        return params

    def _extract_from_json(self, data: Any, prefix: str) -> List[Dict[str, Any]]:
        params = []
        if isinstance(data, dict):
            for key, value in data.items():
                full_name = f"{prefix}.{key}" if prefix else key
                if isinstance(value, (dict, list)):
                    params.extend(self._extract_from_json(value, full_name))
                elif any(p in key.lower() for p in COMMON_PARAMETERS):
                    params.append({
                        "name": full_name,
                        "source": "json_response",
                        "type": self._infer_type(str(value)),
                        "required": True,
                        "injection_points": [],
                        "example_value": str(value)[:100],
                    })
        elif isinstance(data, list):
            for item in data[:5]:
                params.extend(self._extract_from_json(item, prefix))
        return params

    async def _extract_from_schema(self, endpoint: Dict[str, Any]) -> List[Dict[str, Any]]:
        params = []
        schema = endpoint.get("schema", {})
        if schema and "paths" in schema:
            for path, methods in schema["paths"].items():
                for method, details in methods.items():
                    if "parameters" in details:
                        for param in details["parameters"]:
                            params.append({
                                "name": param.get("name", "unknown"),
                                "source": "openapi_schema",
                                "type": param.get("type", "string"),
                                "required": param.get("required", False),
                                "injection_points": [],
                                "example_value": param.get("example", ""),
                            })
                    if "requestBody" in details:
                        content = details["requestBody"].get("content", {})
                        for media_type, body in content.items():
                            schema_body = body.get("schema", {})
                            if "properties" in schema_body:
                                for prop_name, prop_info in schema_body["properties"].items():
                                    params.append({
                                        "name": prop_name,
                                        "source": "openapi_request_body",
                                        "type": prop_info.get("type", "string"),
                                        "required": prop_name in schema_body.get("required", []),
                                        "injection_points": [],
                                        "example_value": prop_info.get("example", ""),
                                    })
        return params

    async def _fuzz_parameters(self, url: str) -> List[Dict[str, Any]]:
        params = []
        test_values = {
            "email": "test@example.com",
            "username": "admin",
            "user_id": 1,
            "token": "test_token_123",
            "code": "123456",
            "password": "TestPass123!",
        }
        for param_name, test_value in test_values.items():
            try:
                test_url = f"{url}?{param_name}={test_value}"
                resp = await self.client.get(test_url)
                injection_points = []
                for inj_type, patterns in INJECTION_PATTERNS.items():
                    for pattern in patterns:
                        test_inj = f"{url}?{param_name}="
                        if inj_type == "sql":
                            test_inj += f"'{test_value}' OR '1'='1"
                        elif inj_type == "nosql":
                            test_inj += '{"$ne": ""}'
                        elif inj_type == "ldap":
                            test_inj += "*)(uid=*))"
                        else:
                            test_inj += f"; {test_value}"
                        try:
                            inj_resp = await self.client.get(test_inj)
                            if inj_resp.status_code != resp.status_code or len(inj_resp.text) != len(resp.text):
                                injection_points.append(inj_type)
                        except Exception:
                            pass
                if resp.status_code != 404:
                    params.append({
                        "name": param_name,
                        "source": "fuzzing",
                        "type": self._infer_type(str(test_value)),
                        "required": False,
                        "injection_points": injection_points,
                        "example_value": str(test_value),
                    })
            except Exception:
                pass
        return params
