import hashlib
import json
import logging
from typing import Any, Dict, List, Optional, Set

logger = logging.getLogger(__name__)


class Fingerprint:
    def __init__(self):
        self.known_fingerprints: Dict[str, Dict[str, Any]] = {}
        self.component_versions: Dict[str, Set[str]] = {}

    def calculate(self, response: Dict[str, Any]) -> str:
        components = {
            "status": response.get("status", response.get("status_code", 0)),
            "headers": self._normalize_headers(response.get("headers", response.get("response_headers", {}))),
            "body_hash": self._hash_body(response.get("body", response.get("text", ""))),
            "content_type": response.get("content_type", ""),
        }
        fingerprint_str = json.dumps(components, sort_keys=True)
        return hashlib.sha256(fingerprint_str.encode()).hexdigest()[:16]

    def identify_technology(self, response: Dict[str, Any]) -> List[Dict[str, str]]:
        technologies = []
        headers = response.get("headers", response.get("response_headers", {}))
        normalized = {k.lower(): v for k, v in headers.items()}
        signatures = [
            ("server", "server", "Web Server"),
            ("x-powered-by", "x-powered-by", "Framework"),
            ("x-aspnet-version", "x-aspnet-version", "ASP.NET"),
            ("x-generator", "x-generator", "CMS"),
            ("set-cookie", None, "Session"),
        ]
        for header_name, _, tech_name in signatures:
            value = normalized.get(header_name)
            if value:
                technologies.append({"technology": tech_name, "header": header_name, "value": value[:100]})
        body = response.get("body", response.get("text", ""))
        tech_signals = {
            "jQuery": "jQuery",
            "React": "React",
            "Angular": "Angular",
            "Vue": "Vue.js",
            "Django": "Django",
            "Laravel": "Laravel",
            "Symfony": "Symfony",
            "Express": "Express.js",
            "Spring": "Spring Boot",
            "Rails": "Ruby on Rails",
            "ASP.NET": "ASP.NET",
            "wp-content": "WordPress",
            "wp-includes": "WordPress",
            "Drupal": "Drupal",
            "Joomla": "Joomla",
        }
        for signal, name in tech_signals.items():
            if signal.lower() in body.lower():
                if not any(t["technology"] == name for t in technologies):
                    technologies.append({"technology": name, "signal": signal, "source": "body"})
        return technologies

    def detect_auth_mechanism(self, response: Dict[str, Any]) -> List[str]:
        mechanisms = []
        text = json.dumps(response).lower()
        if "bearer" in text or "jwt" in text or '"alg"' in text:
            mechanisms.append("jwt_bearer")
        if "session" in text and ("cookie" in text or "sid" in text):
            mechanisms.append("cookie_session")
        if "oauth" in text or "oidc" in text or "openid" in text:
            mechanisms.append("oauth_oidc")
        if "saml" in text or "assertion" in text:
            mechanisms.append("saml")
        if "apikey" in text or "api_key" in text or "x-api-key" in text:
            mechanisms.append("api_key")
        if "basic" in text or "authorization" in text:
            mechanisms.append("http_basic")
        if "csrf" in text or "xsrf" in text or "csrf-token" in text:
            mechanisms.append("csrf_protected")
        return mechanisms

    def is_known_fingerprint(self, fingerprint: str) -> bool:
        return fingerprint in self.known_fingerprints

    def store_fingerprint(self, fingerprint: str, metadata: Dict[str, Any]) -> None:
        self.known_fingerprints[fingerprint] = {
            "metadata": metadata,
            "first_seen": metadata.get("timestamp", 0),
            "references": 1,
        }

    def add_component_version(self, component: str, version: str) -> None:
        if component not in self.component_versions:
            self.component_versions[component] = set()
        self.component_versions[component].add(version)

    def get_known_versions(self, component: str) -> List[str]:
        return sorted(self.component_versions.get(component, set()))

    def _normalize_headers(self, headers: Dict[str, str]) -> Dict[str, str]:
        return {k.lower(): v[:200] for k, v in headers.items()}

    def _hash_body(self, body: str) -> str:
        if not body:
            return ""
        return hashlib.md5(body.encode()[:4096]).hexdigest()
