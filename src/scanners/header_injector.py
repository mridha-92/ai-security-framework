import asyncio
import logging
from typing import Any, Dict, List
from urllib.parse import urljoin

import httpx

logger = logging.getLogger(__name__)

HEADER_INJECTION_TESTS = [
    {
        "name": "host_header_override",
        "headers": {"Host": "evil.com"},
        "expected_indicators": ["evil.com", "reset_link", "click here"],
    },
    {
        "name": "x_forwarded_host",
        "headers": {"X-Forwarded-Host": "evil.com"},
        "expected_indicators": ["evil.com"],
    },
    {
        "name": "x_forwarded_for",
        "headers": {"X-Forwarded-For": "127.0.0.1"},
        "expected_indicators": [],
    },
    {
        "name": "referer_injection",
        "headers": {"Referer": "https://evil.com/reset"},
        "expected_indicators": ["evil.com"],
    },
    {
        "name": "origin_injection",
        "headers": {"Origin": "https://evil.com"},
        "expected_indicators": ["evil.com"],
    },
    {
        "name": "x_real_ip",
        "headers": {"X-Real-IP": "127.0.0.1"},
        "expected_indicators": [],
    },
    {
        "name": "x_rewrite_url",
        "headers": {"X-Rewrite-URL": "/reset?email=attacker@evil.com"},
        "expected_indicators": ["attacker@evil.com"],
    },
    {
        "name": "x_original_url",
        "headers": {"X-Original-URL": "/admin/reset"},
        "expected_indicators": [],
    },
    {
        "name": "x_http_method_override",
        "headers": {"X-HTTP-Method-Override": "PUT"},
        "expected_indicators": [],
    },
    {
        "name": "content_type_bypass",
        "headers": {"Content-Type": "application/x-www-form-urlencoded; charset=utf-7"},
        "expected_indicators": [],
    },
]


class HeaderInjector:
    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout
        self.client = httpx.AsyncClient(timeout=timeout, verify=False)

    async def test(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        logger.info("Starting header injection testing")
        findings = {
            "header_injection_vulnerabilities": [],
            "host_header_injection": [],
            "cors_misconfigurations": [],
            "security_header_analysis": [],
            "risk_score": 0,
        }
        endpoints = self._extract_endpoints(flow)
        tasks = [
            self._test_header_injections(endpoints),
            self._test_host_header(endpoints),
            self._test_cors(endpoints),
            self._analyze_security_headers(endpoints),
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
        return urls[:10]

    async def _test_header_injections(self, endpoints: List[str]) -> Dict[str, Any]:
        findings = []
        for url in endpoints:
            for test in HEADER_INJECTION_TESTS:
                try:
                    resp = await self.client.get(url, headers=test["headers"])
                    if resp.status_code in (200, 201, 302, 301):
                        content_lower = (resp.text + json.dumps(dict(resp.headers))).lower()
                        matched = [ind for ind in test["expected_indicators"] if ind.lower() in content_lower]
                        if matched:
                            findings.append({
                                "url": url,
                                "test": test["name"],
                                "headers_used": test["headers"],
                                "matched_indicators": matched,
                                "status": resp.status_code,
                                "confidence": 0.7,
                            })
                except Exception as e:
                    logger.debug(f"Header test {test['name']} failed: {e}")
        return {"header_injection_vulnerabilities": findings}

    async def _test_host_header(self, endpoints: List[str]) -> Dict[str, Any]:
        findings = []
        for url in endpoints:
            try:
                resp = await self.client.get(url, headers={"Host": "attacker-controlled.com"})
                if any(indicator in resp.text.lower() for indicator in ["attacker-controlled", "reset link", "email sent"]):
                    findings.append({
                        "url": url,
                        "type": "host_header_injection",
                        "description": "Reset link may use Host header",
                        "confidence": 0.8,
                    })
                reset_resp = await self.client.post(
                    url,
                    data={"email": "test@example.com"},
                    headers={"Host": "evil.com"},
                    follow_redirects=False,
                )
                location = reset_resp.headers.get("location", reset_resp.headers.get("Location", ""))
                if "evil.com" in location:
                    findings.append({
                        "url": url,
                        "type": "host_header_injection_with_redirect",
                        "description": "Redirect uses attacker-controlled Host",
                        "redirect_to": location,
                        "confidence": 1.0,
                    })
            except Exception as e:
                logger.debug(f"Host header test failed: {e}")
        return {"host_header_injection": findings}

    async def _test_cors(self, endpoints: List[str]) -> Dict[str, Any]:
        findings = []
        for url in endpoints:
            try:
                resp = await self.client.options(url, headers={"Origin": "https://evil.com"})
                acao = resp.headers.get("access-control-allow-origin", "")
                acac = resp.headers.get("access-control-allow-credentials", "")
                if acao == "*" or acao == "https://evil.com":
                    findings.append({
                        "url": url,
                        "type": "cors_misconfiguration",
                        "access_control_allow_origin": acao,
                        "access_control_allow_credentials": acac,
                        "confidence": 0.9 if acao == "*" else 0.7,
                    })
            except Exception:
                pass
        return {"cors_misconfigurations": findings}

    async def _analyze_security_headers(self, endpoints: List[str]) -> Dict[str, Any]:
        findings = []
        required_headers = [
            "strict-transport-security",
            "content-security-policy",
            "x-content-type-options",
            "x-frame-options",
            "x-xss-protection",
            "referrer-policy",
            "permissions-policy",
            "cache-control",
        ]
        for url in endpoints[:3]:
            try:
                resp = await self.client.get(url)
                present = [h for h in required_headers if h in resp.headers]
                missing = [h for h in required_headers if h not in resp.headers]
                findings.append({
                    "url": url,
                    "present_headers": present,
                    "missing_headers": missing,
                    "score": len(present) / len(required_headers) * 100,
                })
            except Exception:
                pass
        return {"security_header_analysis": findings}

    def _calculate_risk(self, findings: Dict[str, Any]) -> int:
        risk = 0
        for f in findings.get("host_header_injection", []):
            risk += 25 if f.get("confidence", 0) >= 0.8 else 15
        risk += len(findings.get("cors_misconfigurations", [])) * 15
        risk += len(findings.get("header_injection_vulnerabilities", [])) * 10
        return min(risk, 100)
