import asyncio
import ipaddress
import logging
import random
import socket
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse

import httpx

logger = logging.getLogger(__name__)

USER_AGENTS = [
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 Chrome/120.0.0.0 Safari/537.36",
    "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 Safari/605.1.15",
    "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/119.0.0.0 Safari/537.36",
    "Mozilla/5.0 (iPhone; CPU iPhone OS 17_1 like Mac OS X) AppleWebKit/605.1.15 Mobile/15E148",
]


class NetworkUtils:
    @staticmethod
    def random_user_agent() -> str:
        return random.choice(USER_AGENTS)

    @staticmethod
    def parse_url(url: str) -> Dict[str, Any]:
        parsed = urlparse(url)
        return {
            "scheme": parsed.scheme,
            "hostname": parsed.hostname,
            "port": parsed.port or (443 if parsed.scheme == "https" else 80),
            "path": parsed.path or "/",
            "query": parsed.query,
            "fragment": parsed.fragment,
        }

    @staticmethod
    def is_valid_url(url: str) -> bool:
        try:
            result = urlparse(url)
            return all([result.scheme, result.netloc]) and result.scheme in ("http", "https")
        except Exception:
            return False

    @staticmethod
    def normalize_url(base: str, path: str) -> str:
        base = base.rstrip("/")
        path = path.lstrip("/") if not path.startswith("http") else path
        if path.startswith("http"):
            return path
        return f"{base}/{path}"

    @staticmethod
    def is_internal_ip(hostname: str) -> bool:
        try:
            ip = ipaddress.ip_address(hostname)
            return ip.is_private or ip.is_loopback or ip.is_link_local
        except ValueError:
            try:
                ip_str = socket.gethostbyname(hostname)
                ip = ipaddress.ip_address(ip_str)
                return ip.is_private or ip.is_loopback
            except (socket.gaierror, ValueError):
                return False

    @staticmethod
    def extract_domain(url: str) -> str:
        parsed = urlparse(url)
        return parsed.hostname or ""

    @staticmethod
    async def health_check(url: str, timeout: float = 5.0) -> Dict[str, Any]:
        try:
            async with httpx.AsyncClient(timeout=timeout, verify=False) as client:
                start = asyncio.get_event_loop().time()
                resp = await client.get(url)
                elapsed = asyncio.get_event_loop().time() - start
                return {
                    "reachable": True,
                    "status_code": resp.status_code,
                    "response_time_ms": round(elapsed * 1000, 2),
                    "server": resp.headers.get("server", "unknown"),
                }
        except Exception as e:
            return {"reachable": False, "error": str(e)}

    @staticmethod
    def build_request_data(method: str, params: Dict[str, Any]) -> Dict[str, Any]:
        data: Dict[str, Any] = {"method": method}
        if method in ("GET", "HEAD", "DELETE"):
            data["params"] = params
        else:
            data["data"] = params
        return data

    @staticmethod
    def get_redirect_chain(responses: List[httpx.Response]) -> List[str]:
        chain = []
        for resp in responses:
            location = resp.headers.get("location") or resp.headers.get("Location")
            if location:
                chain.append(str(resp.url))
                chain.append(location)
        return chain
