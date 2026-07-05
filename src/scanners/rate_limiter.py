import asyncio
import logging
import time
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import httpx

logger = logging.getLogger(__name__)


class RateLimiter:
    def __init__(self, timeout: float = 10.0):
        self.timeout = timeout
        self.client = httpx.AsyncClient(timeout=timeout, verify=False)

    async def test(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        logger.info("Starting rate limit testing")
        findings = {
            "rate_limited_endpoints": [],
            "bypassable_endpoints": [],
            "no_rate_limiting": [],
            "risk_score": 0,
        }
        endpoints = self._extract_endpoints(flow)
        for ep in endpoints:
            result = await self._test_endpoint(ep)
            if result["has_rate_limit"]:
                findings["rate_limited_endpoints"].append(result)
                bypass_result = await self._test_bypasses(ep)
                if bypass_result["bypassable"]:
                    findings["bypassable_endpoints"].append(bypass_result)
            else:
                findings["no_rate_limiting"].append(result)
        risk = len(findings["no_rate_limiting"]) * 15
        risk += len(findings["bypassable_endpoints"]) * 25
        findings["risk_score"] = min(risk, 100)
        return findings

    def _extract_endpoints(self, flow: Dict[str, Any]) -> List[Dict[str, Any]]:
        endpoints = []
        for step in flow.get("steps", []):
            if step.get("success") and step.get("url"):
                endpoints.append({
                    "url": step.get("url"),
                    "method": step.get("method", "POST"),
                    "name": step.get("name", "unknown"),
                })
        return endpoints

    async def _test_endpoint(self, endpoint: Dict[str, Any]) -> Dict[str, Any]:
        url = endpoint["url"]
        method = endpoint["method"]
        result = {
            "url": url,
            "method": method,
            "name": endpoint["name"],
            "has_rate_limit": False,
            "responses": [],
        }
        try:
            for i in range(6):
                if method == "POST":
                    resp = await self.client.post(url, data={"email": f"test{i}@example.com"})
                else:
                    resp = await self.client.get(url)
                result["responses"].append({
                    "attempt": i + 1,
                    "status": resp.status_code,
                    "headers": dict(resp.headers),
                })
                if resp.status_code == 429:
                    result["has_rate_limit"] = True
                    retry_after = resp.headers.get("retry-after", resp.headers.get("Retry-After", "unknown"))
                    result["retry_after"] = retry_after
                    break
                delay_header = (
                    resp.headers.get("x-ratelimit-remaining") or
                    resp.headers.get("X-RateLimit-Remaining") or
                    resp.headers.get("x-ratelimit-reset")
                )
                if delay_header:
                    result["has_rate_limit"] = True
                    try:
                        remaining = int(delay_header)
                        if remaining == 0:
                            break
                    except (ValueError, TypeError):
                        pass
        except Exception as e:
            result["error"] = str(e)
        return result

    async def _test_bypasses(self, endpoint: Dict[str, Any]) -> Dict[str, Any]:
        url = endpoint["url"]
        method = endpoint["method"]
        result = {
            "url": url,
            "method": method,
            "name": endpoint["name"],
            "bypassable": False,
            "bypass_methods": [],
        }
        bypass_headers = [
            {"X-Forwarded-For": "127.0.0.1"},
            {"X-Forwarded-For": "10.0.0.1"},
            {"X-Real-IP": "127.0.0.1"},
            {"X-Originating-IP": "127.0.0.1"},
            {"Client-IP": "127.0.0.1"},
            {"True-Client-IP": "127.0.0.1"},
            {"X-Remote-IP": "127.0.0.1"},
            {"X-Client-IP": "127.0.0.1"},
        ]
        try:
            for headers in bypass_headers:
                for i in range(5):
                    data = {"email": f"bypass{i}@test.com"}
                    if method == "POST":
                        resp = await self.client.post(url, data=data, headers=headers)
                    else:
                        resp = await self.client.get(url, headers=headers)
                    if resp.status_code != 429:
                        result["bypassable"] = True
                        result["bypass_methods"].append({
                            "headers": headers,
                            "attempt": i + 1,
                            "status": resp.status_code,
                        })
                        break
        except Exception as e:
            result["error"] = str(e)
        return result
