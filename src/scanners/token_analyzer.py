import asyncio
import base64
import hashlib
import json
import logging
import math
import re
import struct
from collections import Counter
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, parse_qs, urlparse

import httpx

logger = logging.getLogger(__name__)

TOKEN_PATTERNS = [
    (r'[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+\.[A-Za-z0-9-_]+', 'jwt'),
    (r'[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}', 'uuid_v4'),
    (r'[a-f0-9]{32}', 'md5'),
    (r'[a-f0-9]{40}', 'sha1'),
    (r'[a-f0-9]{64}', 'sha256'),
    (r'[A-Za-z0-9+/=]{20,}', 'base64'),
    (r'\b\d{6,8}\b', 'numeric_otp'),
    (r'[A-Z2-7]{16,}', 'base32_secret'),
]


class TokenAnalyzer:
    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout
        self.client = httpx.AsyncClient(timeout=timeout, verify=False)

    async def analyze(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        logger.info("Starting token analysis")
        findings = {
            "tokens_found": [],
            "weak_tokens": [],
            "predictable_tokens": [],
            "token_leaks": [],
            "jwt_analysis": [],
            "entropy_scores": {},
            "risk_score": 0,
        }
        tasks = [
            self._extract_tokens_from_flow(flow),
            self._analyze_jwt_tokens(flow),
            self._check_token_leaks(flow),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, dict):
                findings.update(result)
        findings["risk_score"] = self._calculate_risk(findings)
        return findings

    async def _extract_tokens_from_flow(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        tokens = []
        all_text = json.dumps(flow)
        for pattern, token_type in TOKEN_PATTERNS:
            matches = re.findall(pattern, all_text)
            for match in set(matches):
                entropy = self._calculate_entropy(match)
                tokens.append({
                    "value": match[:50],
                    "type": token_type,
                    "entropy": entropy,
                    "length": len(match),
                    "weak": entropy < 3.0,
                })
        weak = [t for t in tokens if t["weak"]]
        return {
            "tokens_found": tokens,
            "weak_tokens": weak,
            "entropy_scores": {t["type"]: t["entropy"] for t in tokens if not t["weak"]},
        }

    def _calculate_entropy(self, token: str) -> float:
        if not token:
            return 0.0
        freq = Counter(token)
        entropy = -sum((count / len(token)) * math.log2(count / len(token)) for count in freq.values())
        return round(entropy, 4)

    async def _analyze_jwt_tokens(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        jwt_findings = []
        all_text = json.dumps(flow)
        jwt_matches = re.findall(r'eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+', all_text)
        for jwt_str in set(jwt_matches):
            analysis = self._decode_jwt(jwt_str)
            jwt_findings.append(analysis)
        return {"jwt_analysis": jwt_findings}

    def _decode_jwt(self, token: str) -> Dict[str, Any]:
        result = {
            "token": token[:80],
            "header": {},
            "payload": {},
            "algorithm": "unknown",
            "issues": [],
        }
        try:
            parts = token.split(".")
            if len(parts) != 3:
                result["issues"].append("Invalid JWT structure")
                return result
            header_b64 = parts[0]
            payload_b64 = parts[1]
            header_padded = header_b64 + "=" * (4 - len(header_b64) % 4)
            payload_padded = payload_b64 + "=" * (4 - len(payload_b64) % 4)
            header = json.loads(base64.urlsafe_b64decode(header_padded))
            payload = json.loads(base64.urlsafe_b64decode(payload_padded))
            result["header"] = header
            result["payload"] = payload
            result["algorithm"] = header.get("alg", "unknown")
            if header.get("alg") == "none":
                result["issues"].append("alg=none vulnerability")
            if "kid" in header:
                result["issues"].append("KID header present - potential injection")
            if header.get("typ") == "JWT" and header.get("alg", "").startswith("HS"):
                result["issues"].append("Symmetric algorithm used - check secret strength")
            if "exp" not in payload:
                result["issues"].append("No expiration claim")
            if "jti" in payload:
                result["issues"].append("JTI present - check replay protection")
        except Exception as e:
            result["issues"].append(f"Decode error: {e}")
        return result

    async def _check_token_leaks(self, flow: Dict[str, Any]) -> Dict[str, Any]:
        leaks = []
        steps = flow.get("steps", [])
        for step in steps:
            headers = step.get("response_headers", {})
            for header, value in headers.items():
                for pattern, ttype in TOKEN_PATTERNS:
                    if re.search(pattern, value):
                        leaks.append({
                            "header": header,
                            "type": ttype,
                            "value_preview": value[:40],
                            "step": step.get("name", "unknown"),
                        })
            location = headers.get("location", headers.get("Location", ""))
            if location and "token" in location.lower():
                leaks.append({
                    "header": "location",
                    "type": "url_token_leak",
                    "value_preview": location[:80],
                    "step": step.get("name", "unknown"),
                })
        return {"token_leaks": leaks}

    def _calculate_risk(self, findings: Dict[str, Any]) -> int:
        risk = 0
        risk += len(findings.get("weak_tokens", [])) * 10
        risk += len(findings.get("token_leaks", [])) * 25
        for jwt in findings.get("jwt_analysis", []):
            if any("none" in i or "vulnerability" in i for i in jwt.get("issues", [])):
                risk += 30
        return min(risk, 100)
