import asyncio
import json
import logging
from typing import Any, Dict, List, Optional
from urllib.parse import urljoin

import httpx

logger = logging.getLogger(__name__)


class LogicTester:
    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout
        self.client = httpx.AsyncClient(timeout=timeout, verify=False)

    async def test(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        logger.info("Starting logic vulnerability testing")
        findings = {
            "idor_vulnerabilities": [],
            "parameter_pollution": [],
            "race_conditions": [],
            "insecure_direct_object_reference": [],
            "privilege_escalation": [],
            "business_logic_flaws": [],
            "risk_score": 0,
        }
        endpoints = self._extract_endpoints(flow)
        tasks = [
            self._test_idor(endpoints),
            self._test_parameter_pollution(endpoints),
            self._test_race_condition(endpoints),
            self._test_privilege_escalation(endpoints, flow),
            self._test_business_logic(flow),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, dict):
                for key in result:
                    if key in findings:
                        findings[key].extend(result[key] if isinstance(result[key], list) else [result[key]])
        findings["risk_score"] = self._calculate_risk(findings)
        return findings

    def _extract_endpoints(self, flow: Dict[str, Any]) -> List[Dict[str, Any]]:
        endpoints = []
        for step in flow.get("steps", []):
            endpoints.append({
                "url": step.get("url", ""),
                "method": step.get("method", "POST"),
                "name": step.get("name", "unknown"),
            })
        return endpoints

    async def _test_idor(self, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        findings = []
        idor_params = ["user_id", "userId", "uid", "id", "account", "account_id", "customer_id"]
        test_ids = ["1", "2", "admin", "000000", "999999"]
        for ep in endpoints:
            if not ep["url"]:
                continue
            for param in idor_params:
                for test_id in test_ids:
                    try:
                        test_url = f"{ep['url']}?{param}={test_id}"
                        resp = await self.client.get(test_url)
                        if resp.status_code in (200, 201) and "error" not in resp.text.lower()[:200]:
                            findings.append({
                                "endpoint": ep["url"],
                                "parameter": param,
                                "test_value": test_id,
                                "status": resp.status_code,
                                "type": "idor",
                                "confidence": 0.5 if test_id != "admin" else 0.7,
                            })
                    except Exception:
                        pass
        return {"idor_vulnerabilities": findings}

    async def _test_parameter_pollution(self, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        findings = []
        for ep in endpoints[:5]:
            if not ep["url"]:
                continue
            try:
                pollution_data = {"email": "attacker@test.com", "email": "victim@test.com"}
                resp = await self.client.post(ep["url"], data=pollution_data)
                if resp.status_code in (200, 201, 302):
                    findings.append({
                        "endpoint": ep["url"],
                        "type": "http_parameter_pollution",
                        "description": "Duplicate email parameter accepted",
                        "confidence": 0.6,
                    })
            except Exception:
                pass
            try:
                json_payload = {"user_id": 1, "user_id": 2}
                resp = await self.client.post(ep["url"], json=json_payload)
                if resp.status_code in (200, 201, 302):
                    findings.append({
                        "endpoint": ep["url"],
                        "type": "json_parameter_pollution",
                        "description": "Duplicate JSON keys accepted",
                        "confidence": 0.6,
                    })
            except Exception:
                pass
        return {"parameter_pollution": findings}

    async def _test_race_condition(self, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        findings = []
        for ep in endpoints[:3]:
            if not ep["url"]:
                continue
            try:
                request_data = {"email": "race@test.com"}
                responses = await asyncio.gather(
                    *[self.client.post(ep["url"], data=request_data) for _ in range(5)],
                    return_exceptions=True
                )
                statuses = [r.status_code for r in responses if isinstance(r, httpx.Response)]
                if len(set(statuses)) > 1:
                    success_count = sum(1 for s in statuses if s in (200, 201))
                    if success_count > 1:
                        findings.append({
                            "endpoint": ep["url"],
                            "type": "race_condition",
                            "description": "Multiple simultaneous requests succeeded",
                            "attempts": 5,
                            "success_count": success_count,
                            "confidence": 0.5,
                        })
            except Exception:
                pass
        return {"race_conditions": findings}

    async def _test_privilege_escalation(self, endpoints: List[Dict[str, Any]], flow: Dict[str, Any]) -> Dict[str, Any]:
        findings = []
        attempt_order = ["user", "admin", "support"]
        for ep in endpoints[:5]:
            if not ep["url"]:
                continue
            prev_responses = []
            for role in attempt_order:
                try:
                    headers = {"X-Role": role, "X-User-Type": role}
                    resp = await self.client.get(ep["url"], headers=headers)
                    if prev_responses:
                        prev = prev_responses[-1]
                        if resp.status_code in (200, 201) and prev.status_code in (403, 401):
                            findings.append({
                                "endpoint": ep["url"],
                                "type": "privilege_escalation",
                                "from_role": attempt_order[attempt_order.index(role) - 1],
                                "to_role": role,
                                "status": resp.status_code,
                                "confidence": 0.4,
                            })
                    prev_responses.append(resp)
                except Exception:
                    pass
        return {"privilege_escalation": findings}

    async def _test_business_logic(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        findings = []
        steps = flow.get("steps", [])
        for i, step in enumerate(steps):
            if i > 0:
                try:
                    skip_resp = await self.client.post(step.get("url", ""), data={"direct": "access"})
                    if skip_resp.status_code in (200, 201, 302):
                        findings.append({
                            "step": step.get("name", "unknown"),
                            "type": "business_logic_flaw",
                            "description": f"Step '{step['name']}' accessible without completing previous steps",
                            "confidence": 0.7,
                        })
                except Exception:
                    pass
        return {"business_logic_flaws": findings}

    def _calculate_risk(self, findings: Dict[str, Any]) -> int:
        risk = 0
        risk += len(findings.get("idor_vulnerabilities", [])) * 20
        risk += len(findings.get("race_conditions", [])) * 30
        risk += len(findings.get("privilege_escalation", [])) * 35
        risk += len(findings.get("business_logic_flaws", [])) * 15
        risk += len(findings.get("parameter_pollution", [])) * 10
        return min(risk, 100)
