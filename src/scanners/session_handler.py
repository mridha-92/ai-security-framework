import asyncio
import json
import logging
import re
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import httpx

logger = logging.getLogger(__name__)


class SessionHandler:
    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout
        self.client = httpx.AsyncClient(timeout=timeout, verify=False)

    async def test(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        logger.info("Starting session handling testing")
        findings = {
            "session_fixation": [],
            "weak_session_tokens": [],
            "missing_logout": [],
            "session_timeout_issues": [],
            "cookie_analysis": [],
            "risk_score": 0,
        }
        endpoints = self._extract_endpoints(flow)
        tasks = [
            self._test_session_fixation(endpoints),
            self._analyze_cookies(endpoints),
            self._test_session_timeout(endpoints),
            self._check_logout(endpoints),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, dict):
                for key in result:
                    if key in findings:
                        findings[key].extend(result[key] if isinstance(result[key], list) else [result[key]])
        findings["risk_score"] = self._calculate_risk(findings)
        return findings

    def _extract_endpoints(self, flow: Dict[str, Any]) -> List[str]:
        urls = []
        for step in flow.get("steps", []):
            url = step.get("url", "")
            if url and url not in urls:
                urls.append(url)
        endpoints = flow.get("endpoint_roles", {})
        for role_list in endpoints.values():
            for url in role_list:
                if url not in urls:
                    urls.append(url)
        return urls[:10]

    async def _test_session_fixation(self, endpoints: List[str]) -> Dict[str, Any]:
        findings = []
        for url in endpoints:
            try:
                resp1 = await self.client.get(url)
                cookies1 = dict(resp1.cookies)
                if not cookies1:
                    continue
                custom_session = {"session": "attacker_session_id_12345"}
                resp2 = await self.client.post(url, data=custom_session)
                resp3 = await self.client.get(url)
                if resp2.status_code in (200, 201, 302):
                    post_cookies = dict(resp2.cookies)
                    for cookie_name, cookie_value in cookies1.items():
                        if cookie_name in post_cookies:
                            findings.append({
                                "url": url,
                                "type": "session_fixation",
                                "cookie_name": cookie_name,
                                "original_value_preview": str(cookie_value)[:20],
                                "description": "Session ID appears fixable",
                                "confidence": 0.5,
                            })
            except Exception as e:
                logger.debug(f"Session fixation test failed: {e}")
        return {"session_fixation": findings}

    async def _analyze_cookies(self, endpoints: List[str]) -> Dict[str, Any]:
        findings = []
        for url in endpoints[:5]:
            try:
                resp = await self.client.get(url)
                for cookie in resp.cookies:
                    analysis = {
                        "name": cookie.name,
                        "domain": cookie.domain,
                        "path": cookie.path,
                        "secure": cookie.secure,
                        "httponly": cookie.has_attribute("httponly"),
                        "samesite": cookie.get("samesite", "none"),
                        "value_preview": cookie.value[:30] if cookie.value else "",
                        "issues": [],
                    }
                    if not cookie.secure:
                        analysis["issues"].append("Missing Secure flag")
                    if not cookie.has_attribute("httponly"):
                        analysis["issues"].append("Missing HttpOnly flag")
                    samesite = cookie.get("samesite", "").lower()
                    if not samesite or samesite == "none":
                        analysis["issues"].append("SameSite not set or set to None")
                    if len(cookie.value or "") < 16:
                        analysis["issues"].append("Short session value - may be predictable")
                    analysis["entropy"] = self._estimate_entropy(cookie.value or "")
                    findings.append(analysis)
            except Exception:
                pass
        return {"cookie_analysis": findings}

    async def _test_session_timeout(self, endpoints: List[str]) -> Dict[str, Any]:
        findings = []
        for url in endpoints[:3]:
            try:
                resp = await self.client.post(url, data={"email": "test@example.com"})
                max_age = resp.headers.get("max-age", resp.headers.get("Max-Age", ""))
                if max_age:
                    try:
                        if int(max_age) > 86400:
                            findings.append({
                                "url": url,
                                "type": "long_session_timeout",
                                "max_age_seconds": int(max_age),
                                "description": f"Session timeout of {max_age}s exceeds recommended 24h",
                                "confidence": 0.8,
                            })
                    except (ValueError, TypeError):
                        pass
            except Exception:
                pass
        return {"session_timeout_issues": findings}

    async def _check_logout(self, endpoints: List[str]) -> Dict[str, Any]:
        findings = []
        logout_paths = ["/logout", "/signout", "/sign-out", "/auth/logout", "/api/logout"]
        for base_url in endpoints:
            parsed = httpx.URL(base_url)
            for logout_path in logout_paths:
                try:
                    logout_url = str(parsed.copy_with(path=logout_path))
                    resp = await self.client.post(logout_url, follow_redirects=False)
                    if resp.status_code in (405, 404):
                        findings.append({
                            "url": base_url,
                            "type": "missing_logout",
                            "tested_path": logout_path,
                            "status": resp.status_code,
                            "description": f"No logout endpoint at {logout_path}",
                            "confidence": 0.6,
                        })
                except Exception:
                    pass
        return {"missing_logout": findings}

    def _estimate_entropy(self, value: str) -> float:
        if not value:
            return 0.0
        from collections import Counter
        import math
        freq = Counter(value)
        return -sum((c / len(value)) * math.log2(c / len(value)) for c in freq.values())

    def _calculate_risk(self, findings: Dict[str, Any]) -> int:
        risk = 0
        risk += len(findings.get("session_fixation", [])) * 30
        risk += len(findings.get("missing_logout", [])) * 15
        risk += len(findings.get("session_timeout_issues", [])) * 10
        for cookie in findings.get("cookie_analysis", []):
            if not cookie.get("secure", False):
                risk += 10
            if not cookie.get("httponly", False):
                risk += 10
        return min(risk, 100)
