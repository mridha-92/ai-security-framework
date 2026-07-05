import json
import logging
from datetime import datetime
from pathlib import Path
from typing import Any, Dict, List, Optional
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)


@dataclass
class Finding:
    title: str
    severity: str
    confidence: float
    description: str
    remediation: str
    cwe: Optional[str] = None
    owasp: Optional[str] = None
    cvss: Optional[float] = None
    request_response: Optional[Dict[str, Any]] = None
    poc: Optional[str] = None


class ReportGenerator:
    def __init__(self, output_dir: Optional[str] = None):
        self.output_dir = Path(output_dir or Path(__file__).parent.parent.parent / "output")
        self.output_dir.mkdir(parents=True, exist_ok=True)
        self.findings: List[Finding] = []

    def generate(self, scan_results: Dict[str, Any], target_info: Dict[str, Any]) -> str:
        logger.info("Generating security scan report")
        self._extract_findings(scan_results)
        report_id = f"scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
        report = self._build_report(report_id, scan_results, target_info)
        path = self._export_formats(report, report_id)
        return str(path)

    def _extract_findings(self, scan_results: Dict[str, Any]) -> None:
        self.findings.clear()
        extraction_map = {
            "token_findings": {"weak_tokens": ("Weak Reset Tokens", "high", 0.8),
                               "token_leaks": ("Token Leakage", "high", 0.9),
                               "jwt_analysis": ("JWT Vulnerabilities", "high", 0.85)},
            "rate_limit_findings": {"bypassable_endpoints": ("Rate Limiting Bypass", "medium", 0.7),
                                    "no_rate_limiting": ("Missing Rate Limiting", "medium", 0.6)},
            "logic_findings": {"idor_vulnerabilities": ("Insecure Direct Object Reference", "high", 0.75),
                               "race_conditions": ("Race Condition", "high", 0.65),
                               "privilege_escalation": ("Privilege Escalation", "critical", 0.7),
                               "business_logic_flaws": ("Business Logic Flaws", "medium", 0.6)},
            "header_findings": {"host_header_injection": ("Host Header Injection", "high", 0.8),
                                "cors_misconfigurations": ("CORS Misconfiguration", "medium", 0.7)},
            "session_findings": {"session_fixation": ("Session Fixation", "high", 0.75),
                                 "missing_logout": ("Missing Logout", "low", 0.5)},
            "anomaly_findings": {"anomalies": ("Anomalous Behavior", "medium", 0.6),
                                 "zero_day_suspicions": ("Potential Zero-Day", "high", 0.5)},
            "pattern_findings": {"matched_patterns": ("Suspicious Patterns", "medium", 0.65)},
        }
        for category, sub_map in extraction_map.items():
            category_data = scan_results.get(category, {})
            for sub_key, (title, severity, confidence) in sub_map.items():
                items = category_data.get(sub_key, [])
                if items:
                    self.findings.append(Finding(
                        title=title,
                        severity=severity,
                        confidence=confidence,
                        description=f"Found {len(items)} instance(s) of {title.lower()}",
                        remediation=self._get_remediation(title),
                        cwe=self._get_cwe(title),
                        owasp=self._get_owasp(title),
                        cvss=self._get_cvss(severity),
                        request_response=items[0] if items else None,
                        poc=scan_results.get("proofs_of_concept", [{}])[0].get("code") if scan_results.get("proofs_of_concept") else None,
                    ))

    def _build_report(self, report_id: str, scan_results: Dict[str, Any], target_info: Dict[str, Any]) -> Dict[str, Any]:
        summary = self._generate_summary()
        return {
            "report_id": report_id,
            "generated_at": datetime.now().isoformat(),
            "target": target_info.get("target", "unknown"),
            "scan_profile": target_info.get("profile", "default"),
            "summary": summary,
            "executive_summary": self._generate_executive_summary(summary),
            "findings": [
                {
                    "title": f.title,
                    "severity": f.severity,
                    "confidence": f.confidence,
                    "description": f.description,
                    "remediation": f.remediation,
                    "cwe": f.cwe,
                    "owasp": f.owasp,
                    "cvss": f.cvss,
                    "poc": f.poc,
                }
                for f in self.findings
            ],
            "metrics": {
                "total_endpoints_tested": len(scan_results.get("endpoints_discovered") or []),
                "total_findings": len(self.findings),
                "scan_duration_seconds": scan_results.get("duration", 0),
            },
            "compliance": self._generate_compliance_mapping(),
            "raw_results": scan_results,
        }

    def _generate_summary(self) -> Dict[str, Any]:
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for f in self.findings:
            severity_counts[f.severity] = severity_counts.get(f.severity, 0) + 1
        total = sum(severity_counts.values())
        risk_score = (
            severity_counts["critical"] * 40 +
            severity_counts["high"] * 25 +
            severity_counts["medium"] * 10 +
            severity_counts["low"] * 3
        )
        if total > 0:
            risk_score = min(risk_score / total, 10)
        return {
            "total_findings": total,
            "severity_breakdown": severity_counts,
            "risk_score": round(risk_score, 1),
            "risk_level": "critical" if risk_score >= 8 else "high" if risk_score >= 6 else "medium" if risk_score >= 4 else "low",
        }

    def _generate_executive_summary(self, summary: Dict[str, Any]) -> str:
        risk = summary["risk_level"]
        total = summary["total_findings"]
        breakdown = summary["severity_breakdown"]
        parts = [
            f"Security scan identified {total} potential vulnerabilities.",
            f"Overall risk level: {risk.upper()} ({summary['risk_score']}/10).",
            f"Breakdown: {breakdown['critical']} critical, {breakdown['high']} high, {breakdown['medium']} medium, {breakdown['low']} low severity findings.",
        ]
        if breakdown["critical"] > 0:
            parts.append("IMMEDIATE ACTION REQUIRED: Critical vulnerabilities found.")
        elif breakdown["high"] > 0:
            parts.append("Urgent remediation recommended for high-severity findings.")
        return " ".join(parts)

    def _export_formats(self, report: Dict[str, Any], report_id: str) -> Path:
        report_dir = self.output_dir / report_id
        report_dir.mkdir(parents=True, exist_ok=True)
        json_path = report_dir / "report.json"
        with open(json_path, "w") as f:
            json.dump(report, f, indent=2, default=str)
        markdown_path = report_dir / "report.md"
        with open(markdown_path, "w") as f:
            f.write(self._to_markdown(report))
        return report_dir

    def _to_markdown(self, report: Dict[str, Any]) -> str:
        lines = [
            f"# Security Scan Report",
            f"**Target:** {report['target']}",
            f"**Date:** {report['generated_at']}",
            f"**Risk Score:** {report['summary']['risk_score']}/10 ({report['summary']['risk_level'].upper()})",
            "",
            "## Executive Summary",
            report["executive_summary"],
            "",
            "## Findings Summary",
            f"| Severity | Count |",
            f"|----------|-------|",
        ]
        for sev in ["critical", "high", "medium", "low"]:
            lines.append(f"| {sev.capitalize()} | {report['summary']['severity_breakdown'].get(sev, 0)} |")
        lines.extend(["", "## Detailed Findings", ""])
        for f in report["findings"]:
            lines.extend([
                f"### {f['title']}",
                f"- **Severity:** {f['severity']}",
                f"- **Confidence:** {f['confidence']*100:.0f}%",
                f"- **Description:** {f['description']}",
                f"- **Remediation:** {f['remediation']}",
                f"- **CWE:** {f.get('cwe', 'N/A')}",
                f"- **OWASP:** {f.get('owasp', 'N/A')}",
                f"- **CVSS:** {f.get('cvss', 'N/A')}",
                "",
            ])
        return "\n".join(lines)

    def _generate_compliance_mapping(self) -> Dict[str, List[str]]:
        return {
            "OWASP Top 10:2021": ["A01:2021 - Broken Access Control", "A07:2021 - Identification and Authentication Failures"],
            "CWE": ["CWE-287: Improper Authentication", "CWE-352: Cross-Site Request Forgery", "CWE-307: Improper Restriction of Excessive Auth Attempts"],
            "GDPR": ["Article 32: Security of Processing", "Article 33: Data Breach Notification"],
            "PCI DSS": ["Requirement 6: Develop Security Systems", "Requirement 8: Identify and Authenticate Access"],
            "NIST 800-53": ["IA-2: Identification and Authentication", "AC-3: Access Enforcement"],
        }

    def _get_remediation(self, title: str) -> str:
        remediation_map = {
            "Weak Reset Tokens": "Use cryptographically secure random token generation (e.g., secrets.token_urlsafe(32)). Implement token expiration and single-use validation.",
            "Token Leakage": "Ensure tokens are never transmitted in URLs, referer headers, or logs. Use POST requests and secure cookies with HttpOnly and Secure flags.",
            "JWT Vulnerabilities": "Reject 'none' algorithm. Use asymmetric algorithms (RS256/ES256). Validate all claims including exp, nbf, and aud.",
            "Rate Limiting Bypass": "Implement rate limiting based on IP, session, and account combination. Use server-side enforcement, not client-side.",
            "Missing Rate Limiting": "Implement rate limiting with exponential backoff. Lock accounts after N failed attempts with temporary cooldown.",
            "Insecure Direct Object Reference": "Implement proper authorization checks. Use indirect reference maps. Validate user ownership of requested resources.",
            "Race Condition": "Use database transactions, optimistic locking, or distributed locks. Implement idempotency keys for critical operations.",
            "Privilege Escalation": "Implement strict role-based access control. Validate permissions on every request. Use principle of least privilege.",
            "Business Logic Flaws": "Enforce sequential step completion. Maintain server-side state. Validate that all prerequisites are met.",
            "Host Header Injection": "Use absolute URLs in generated links. Validate Host header against whitelist. Avoid using Host header in redirect URL generation.",
            "CORS Misconfiguration": "Restrict Access-Control-Allow-Origin to specific trusted origins. Avoid using wildcard '*' with credentials.",
            "Session Fixation": "Regenerate session IDs after authentication. Invalidate old sessions. Use secure session management.",
            "Missing Logout": "Implement proper server-side logout that invalidates sessions on both client and server.",
            "Anomalous Behavior": "Investigate unusual error responses and behaviors. Review server logs for attack patterns.",
            "Potential Zero-Day": "Immediately review and patch identified unusual patterns. Engage security team for deep analysis.",
            "Suspicious Patterns": "Review identified attack patterns. Implement WAF rules if necessary. Conduct thorough code review.",
            "Long Session Timeout": "Reduce session timeout to recommended 15-30 minutes. Implement absolute timeout in addition to inactivity timeout.",
        }
        return remediation_map.get(title, "Review and implement security best practices for the identified vulnerability.")

    def _get_cwe(self, title: str) -> str:
        cwe_map = {
            "Weak Reset Tokens": "CWE-330",
            "Token Leakage": "CWE-200",
            "JWT Vulnerabilities": "CWE-345",
            "Rate Limiting Bypass": "CWE-307",
            "Missing Rate Limiting": "CWE-307",
            "Insecure Direct Object Reference": "CWE-639",
            "Race Condition": "CWE-362",
            "Privilege Escalation": "CWE-269",
            "Host Header Injection": "CWE-644",
            "CORS Misconfiguration": "CWE-942",
            "Session Fixation": "CWE-384",
        }
        return cwe_map.get(title, "CWE-287")

    def _get_owasp(self, title: str) -> str:
        owasp_map = {
            "Weak Reset Tokens": "A07:2021",
            "Token Leakage": "A04:2021",
            "JWT Vulnerabilities": "A07:2021",
            "Rate Limiting Bypass": "A07:2021",
            "Missing Rate Limiting": "A07:2021",
            "Insecure Direct Object Reference": "A01:2021",
            "Race Condition": "A01:2021",
            "Privilege Escalation": "A01:2021",
            "Host Header Injection": "A05:2021",
            "CORS Misconfiguration": "A05:2021",
            "Session Fixation": "A07:2021",
        }
        return owasp_map.get(title, "A07:2021")

    def _get_cvss(self, severity: str) -> float:
        cvss_map = {"critical": 9.5, "high": 7.5, "medium": 5.5, "low": 2.5}
        return cvss_map.get(severity, 5.0)
