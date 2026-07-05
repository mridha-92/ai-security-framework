import json
import logging
import re
from collections import Counter, defaultdict
from typing import Any, Dict, List, Optional, Pattern, Tuple

logger = logging.getLogger(__name__)


class PatternRecognizer:
    def __init__(self):
        self.patterns = {
            "rate_limit_bypass": re.compile(r"ratelimit|throttl|429|too many requests", re.I),
            "idor": re.compile(r"user_id|userid|uid|account_id|customer", re.I),
            "host_header": re.compile(r"host|origin|referer", re.I),
            "token_leak": re.compile(r"token=[a-zA-Z0-9]{16,}", re.I),
            "sql_injection": re.compile(r"\b(UNION|SELECT|WHERE|INSERT|DROP|DELETE|UPDATE|OR\s+1=1)\b", re.I),
            "nosql_injection": re.compile(r"\$ne|\$gt|\$where|\$regex|\$nin", re.I),
            "jwt_token": re.compile(r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
            "email_address": re.compile(r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}"),
            "api_key": re.compile(r"(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*['\"][A-Za-z0-9_\-]{16,}['\"]", re.I),
            "base64_data": re.compile(r"[A-Za-z0-9+/]{40,}={0,2}"),
            "cve_pattern": re.compile(r"CVE-\d{4}-\d{4,}", re.I),
        }
        self.vulnerability_signatures: Dict[str, List[Dict[str, Any]]] = defaultdict(list)

    async def analyze(self, flow: Dict[str, Any], scan_results: Dict[str, Any]) -> Dict[str, Any]:
        logger.info("Starting pattern recognition analysis")
        findings = {
            "matched_patterns": [],
            "vulnerability_signatures": [],
            "repeated_attack_surface": [],
            "confidence_ratings": {},
            "risk_score": 0,
        }
        all_text = json.dumps({"flow": flow, "results": scan_results})
        for pattern_name, pattern in self.patterns.items():
            matches = pattern.findall(all_text)
            if matches:
                unique_matches = list(set(matches))[:10]
                findings["matched_patterns"].append({
                    "pattern": pattern_name,
                    "matches_count": len(matches),
                    "unique_samples": unique_matches[:5],
                    "confidence": min(len(matches) * 0.1, 0.95),
                })
        sigs = self._match_vulnerability_signatures(flow, scan_results)
        if sigs:
            findings["vulnerability_signatures"] = sigs
        repeated = self._detect_repeated_patterns(flow)
        if repeated:
            findings["repeated_attack_surface"] = repeated
        conf = self._calculate_confidence(findings)
        findings["confidence_ratings"] = conf
        findings["risk_score"] = self._calculate_risk(findings)
        return findings

    def _match_vulnerability_signatures(self, flow: Dict[str, Any], scan_results: Dict[str, Any]) -> List[Dict[str, Any]]:
        signatures = []
        steps = flow.get("steps", [])
        for i, step in enumerate(steps):
            url = step.get("url", "")
            status = step.get("response_status", 0)
            indicators = step.get("response_indicators", [])
            sig = {
                "step": step.get("name", f"step_{i}"),
                "url": url,
                "status": status,
                "signatures_found": [],
                "severity": "low",
            }
            if status == 200 and "error" in url.lower():
                sig["signatures_found"].append("Error page accessible")
                sig["severity"] = "medium"
            if "admin" in url.lower() and status == 200:
                sig["signatures_found"].append("Admin interface exposed")
                sig["severity"] = "high"
            if indicators:
                for ind in indicators:
                    if "token" in str(ind).lower():
                        sig["signatures_found"].append("Token handling detected")
                    if "error" in str(ind).lower():
                        sig["signatures_found"].append("Error state reachable")
            if sig["signatures_found"]:
                signatures.append(sig)
        for key, value in scan_results.items():
            if isinstance(value, list):
                for item in value[:3]:
                    if isinstance(item, dict):
                        sig_type = item.get("type", "")
                        if sig_type:
                            signatures.append({
                                "step": "scan_result",
                                "finding_type": sig_type,
                                "severity": item.get("confidence", 0.5),
                                "signatures_found": [sig_type],
                            })
        return signatures

    def _detect_repeated_patterns(self, flow: Dict[str, Any]) -> List[Dict[str, Any]]:
        repeated = []
        steps = flow.get("steps", [])
        url_counts = Counter(step.get("url", "") for step in steps)
        for url, count in url_counts.items():
            if count > 2:
                repeated.append({
                    "url": url,
                    "repeat_count": count,
                    "pattern": "repeated_endpoint_access",
                    "implication": "Potential race condition or logic flaw surface",
                })
        status_counts = Counter(step.get("response_status", 0) for step in steps)
        for status, count in status_counts.items():
            if status in (500, 502, 503) and count > 1:
                repeated.append({
                    "status_code": status,
                    "occurrences": count,
                    "pattern": "repeated_server_error",
                    "implication": "Server-side error under specific conditions",
                })
        return repeated

    def _calculate_confidence(self, findings: Dict[str, Any]) -> Dict[str, float]:
        ratings = {}
        for match in findings.get("matched_patterns", []):
            ratings[match["pattern"]] = match["confidence"]
        sig_count = len(findings.get("vulnerability_signatures", []))
        ratings["overall"] = min(
            sum(ratings.values()) / len(ratings) if ratings else 0 + sig_count * 0.05,
            0.95,
        )
        return ratings

    def _calculate_risk(self, findings: Dict[str, Any]) -> int:
        risk = 0
        for match in findings.get("matched_patterns", []):
            if match["pattern"] in ("sql_injection", "nosql_injection", "token_leak"):
                risk += 25
            elif match["pattern"] in ("cve_pattern", "api_key"):
                risk += 20
            else:
                risk += 5
        for sig in findings.get("vulnerability_signatures", []):
            if sig.get("severity") == "high":
                risk += 15
            elif sig.get("severity") == "medium":
                risk += 10
        return min(risk, 100)
