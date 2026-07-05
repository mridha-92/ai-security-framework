import json
import logging
import re
from typing import Any, Dict, List, Optional, Set, Union
from urllib.parse import urlparse

logger = logging.getLogger(__name__)


class Validators:
    @staticmethod
    def validate_url(url: str) -> bool:
        try:
            result = urlparse(url)
            return all([result.scheme, result.netloc]) and result.scheme in ("http", "https")
        except Exception:
            return False

    @staticmethod
    def validate_email(email: str) -> bool:
        pattern = r'^[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}$'
        return bool(re.match(pattern, email))

    @staticmethod
    def validate_token(token: str, min_entropy: float = 3.0) -> Dict[str, Any]:
        from collections import Counter
        import math
        if not token:
            return {"valid": False, "reason": "empty", "entropy": 0}
        freq = Counter(token)
        entropy = -sum((c / len(token)) * math.log2(c / len(token)) for c in freq.values())
        issues = []
        if entropy < min_entropy:
            issues.append(f"Low entropy: {entropy:.2f} (min: {min_entropy})")
        if len(token) < 16:
            issues.append(f"Short length: {len(token)} (recommended: >= 16)")
        if token.isalnum() and not any(c.isupper() for c in token):
            issues.append("Only lowercase alphanumeric")
        return {
            "valid": len(issues) == 0,
            "entropy": round(entropy, 4),
            "length": len(token),
            "issues": issues,
        }

    @staticmethod
    def validate_json(data: str) -> bool:
        try:
            json.loads(data)
            return True
        except (ValueError, TypeError):
            return False

    @staticmethod
    def sanitize_input(value: str, max_length: int = 1000) -> str:
        sanitized = value.strip()
        sanitized = re.sub(r'[<>\'";()]', "", sanitized)
        return sanitized[:max_length]

    @staticmethod
    def validate_scan_config(config: Dict[str, Any]) -> List[str]:
        errors = []
        required = ["target"]
        for field in required:
            if field not in config:
                errors.append(f"Missing required field: {field}")
        if "target" in config:
            if not Validators.validate_url(config["target"]):
                errors.append(f"Invalid target URL: {config['target']}")
        if "profile" in config:
            valid_profiles = {"default", "full", "quick", "passive", "auth_only"}
            if config["profile"] not in valid_profiles:
                errors.append(f"Invalid profile: {config['profile']}")
        if "max_concurrency" in config:
            if not isinstance(config["max_concurrency"], int) or config["max_concurrency"] < 1:
                errors.append("max_concurrency must be positive integer")
        if "timeout" in config:
            if not isinstance(config["timeout"], (int, float)) or config["timeout"] < 1:
                errors.append("timeout must be >= 1 second")
        return errors

    @staticmethod
    def detect_secrets(data: str) -> List[Dict[str, str]]:
        secrets_found = []
        patterns = [
            ("AWS Access Key", r"AKIA[0-9A-Z]{16}"),
            ("AWS Secret Key", r"aws(.{0,20})?['\"][0-9a-zA-Z/+]{40}['\"]"),
            ("GitHub Token", r"(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{36,}"),
            ("Slack Token", r"xox[baprs]-[0-9a-zA-Z-]{10,}"),
            ("Google API Key", r"AIza[0-9A-Za-z\-_]{35}"),
            ("Generic API Key", r"(?:api[_-]?key|apikey|secret)[\s:=]+['\"][A-Za-z0-9_\-]{16,}['\"]"),
            ("JWT Token", r"eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+"),
            ("Private Key", r"-----BEGIN (RSA |EC )?PRIVATE KEY-----"),
        ]
        for name, pattern in patterns:
            matches = re.findall(pattern, data)
            for match in set(matches):
                secrets_found.append({"type": name, "value_preview": match[:30]})
        return secrets_found

    @staticmethod
    def validate_ip_address(ip: str) -> bool:
        import ipaddress
        try:
            ipaddress.ip_address(ip)
            return True
        except ValueError:
            return False

    @staticmethod
    def validate_domain(domain: str) -> bool:
        pattern = r'^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$'
        return bool(re.match(pattern, domain))
