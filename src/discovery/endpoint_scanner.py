import asyncio
import logging
import re
from typing import Any, Dict, List, Optional, Set
from urllib.parse import urljoin, urlparse, urlunparse

import httpx

logger = logging.getLogger(__name__)

AUTH_ENDPOINT_PATTERNS = [
    r"reset", r"forgot", r"recover", r"password", r"auth",
    r"login", r"signin", r"logout", r"signup", r"register",
    r"verify", r"activate", r"token", r"otp", r"mfa",
    r"2fa", r"totp", r"challenge", r"recovery", r"credential",
    r"change.?password", r"new.?password", r"confirm.?password",
    r"oauth", r"oidc", r"sso", r"saml", r"openid",
    r"callback", r"redirect", r"authorize", r"authenticate",
    r"session", r"secret", r"pin", r"unlock", r"lock",
]

RESPONSE_INDICATORS = [
    "password_reset", "recovery_email", "token_sent",
    "reset_link", "check_email", "verification_code",
    "otp_sent", "mfa_required", "security_question",
]

HEADER_INDICATORS = [
    "x-reset-token", "x-auth-token", "recovery-code",
    "x-password-reset", "x-otp", "x-mfa-token",
]


class EndpointScanner:
    def __init__(self, timeout: float = 30.0, max_concurrent: int = 50):
        self.timeout = timeout
        self.max_concurrent = max_concurrent
        self.semaphore = asyncio.Semaphore(max_concurrent)
        self.client = httpx.AsyncClient(timeout=timeout, verify=False)
        self.discovered: List[Dict[str, Any]] = []

    async def discover(self, target: str) -> List[Dict[str, Any]]:
        logger.info(f"Starting endpoint discovery on {target}")
        tasks = [
            self._spider(target),
            self._check_common_paths(target),
            self._check_graphql(target),
            self._check_swagger(target),
        ]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        for result in results:
            if isinstance(result, list):
                self.discovered.extend(result)
        await self.client.aclose()
        seen: Set[str] = set()
        unique = []
        for ep in self.discovered:
            if ep["url"] not in seen:
                seen.add(ep["url"])
                unique.append(ep)
        logger.info(f"Discovered {len(unique)} unique endpoints")
        return unique

    async def _spider(self, target: str) -> List[Dict[str, Any]]:
        found = []
        try:
            resp = await self.client.get(target)
            if resp.status_code == 200:
                html = resp.text
                links = re.findall(r'href=[\'"]?([^\'" >]+)', html)
                forms = re.findall(r'<form[^>]*action=[\'"]?([^\'" >]+)', html)
                scripts = re.findall(r'<script[^>]*src=[\'"]?([^\'" >]+)', html)
                all_urls = set(links + forms + scripts)
                for url in all_urls:
                    full = urljoin(target, url)
                    if any(re.search(p, full, re.I) for p in AUTH_ENDPOINT_PATTERNS):
                        found.append({
                            "url": full,
                            "source": "spider",
                            "method": "GET",
                            "confidence": 0.7,
                        })
            js_events = re.findall(r'on(Submit|Reset|Click|Change|Focus)=["\']([^"\']+)', html)
            if js_events:
                found.append({
                    "url": target,
                    "source": "javascript_events",
                    "events": js_events,
                    "confidence": 0.5,
                })
            indicators = re.findall(r'(name|id|data-[a-z]+)=["\']([^"\']+)', html)
            for attr, value in indicators:
                if any(ind in value.lower() for ind in RESPONSE_INDICATORS):
                    found.append({
                        "url": target,
                        "source": "response_indicator",
                        "indicator": value,
                        "confidence": 0.8,
                    })
        except Exception as e:
            logger.debug(f"Spider error for {target}: {e}")
        return found

    async def _check_common_paths(self, target: str) -> List[Dict[str, Any]]:
        common_paths = [
            "/reset", "/forgot", "/forgot-password", "/reset-password",
            "/auth/reset", "/api/reset", "/api/v1/reset",
            "/password-reset", "/recover", "/account/recover",
            "/api/auth/reset", "/.well-known/change-password",
            "/login", "/register", "/signup", "/api/auth/login",
            "/api/v1/auth/reset-password", "/oauth/authorize",
            "/api/graphql", "/graphql", "/swagger.json",
            "/api-docs", "/openapi.json", "/v2/api-docs",
        ]
        found = []
        async def check(path: str):
            async with self.semaphore:
                try:
                    url = urljoin(target, path)
                    resp = await self.client.get(url)
                    if resp.status_code in (200, 201, 302, 403, 401):
                        found.append({
                            "url": url,
                            "status": resp.status_code,
                            "source": "common_paths",
                            "method": "GET",
                            "confidence": 0.6,
                            "content_type": resp.headers.get("content-type", ""),
                        })
                    post_resp = await self.client.post(url, data={"test": "1"})
                    if post_resp.status_code not in (405, 404):
                        found.append({
                            "url": url,
                            "status": post_resp.status_code,
                            "source": "common_paths_post",
                            "method": "POST",
                            "confidence": 0.7,
                        })
                except Exception:
                    pass
        await asyncio.gather(*[check(p) for p in common_paths])
        return found

    async def _check_graphql(self, target: str) -> List[Dict[str, Any]]:
        introspection_query = """
        query IntrospectionQuery {
            __schema {
                types { name fields { name type { name kind } } }
                queryType { name }
                mutationType { name }
            }
        }
        """
        found = []
        for path in ["/graphql", "/api/graphql", "/graph"]:
            url = urljoin(target, path)
            try:
                resp = await self.client.post(url, json={"query": introspection_query})
                if resp.status_code == 200 and "data" in resp.text:
                    found.append({
                        "url": url,
                        "source": "graphql_introspection",
                        "method": "POST",
                        "confidence": 1.0,
                        "graphql_available": True,
                    })
            except Exception:
                pass
        return found

    async def _check_swagger(self, target: str) -> List[Dict[str, Any]]:
        swagger_paths = [
            "/swagger.json", "/api-docs", "/openapi.json",
            "/swagger/v1/swagger.json", "/v2/api-docs",
            "/swagger-resources", "/api/swagger.json",
        ]
        found = []
        for path in swagger_paths:
            url = urljoin(target, path)
            try:
                resp = await self.client.get(url)
                if resp.status_code == 200:
                    try:
                        data = resp.json()
                        if "paths" in data or "swagger" in data or "openapi" in data:
                            found.append({
                                "url": url,
                                "source": "swagger",
                                "method": "GET",
                                "confidence": 1.0,
                                "schema": data,
                            })
                    except (ValueError, TypeError):
                        pass
            except Exception:
                pass
        return found
