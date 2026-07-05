import asyncio
import json
import logging
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urljoin

import httpx

from src.core.state_machine import State, StateMachine, Transition

logger = logging.getLogger(__name__)

FLOW_TEMPLATES = {
    "password_reset": [
        {"step": "submit_email", "method": "POST", "expected_state": State.EMAIL_SUBMITTED},
        {"step": "receive_token", "method": "GET", "expected_state": State.TOKEN_RECEIVED},
        {"step": "verify_token", "method": "POST", "expected_state": State.TOKEN_VERIFIED},
        {"step": "set_password", "method": "POST", "expected_state": State.NEW_PASSWORD_SET},
        {"step": "confirm", "method": "POST", "expected_state": State.COMPLETED},
    ],
    "mfa_reset": [
        {"step": "initiate_reset", "method": "POST", "expected_state": State.EMAIL_SUBMITTED},
        {"step": "verify_identity", "method": "POST", "expected_state": State.TOKEN_VERIFIED},
        {"step": "mfa_challenge", "method": "POST", "expected_state": State.MFA_CHALLENGE},
        {"step": "mfa_verify", "method": "POST", "expected_state": State.MFA_VERIFIED},
        {"step": "set_password", "method": "POST", "expected_state": State.NEW_PASSWORD_SET},
        {"step": "complete", "method": "POST", "expected_state": State.COMPLETED},
    ],
    "oauth_flow": [
        {"step": "initiate", "method": "GET", "expected_state": State.OAUTH_REDIRECT},
        {"step": "callback", "method": "GET", "expected_state": State.OAUTH_CALLBACK},
        {"step": "session", "method": "POST", "expected_state": State.SESSION_ESTABLISHED},
    ],
    "security_questions": [
        {"step": "identify_user", "method": "POST", "expected_state": State.EMAIL_SUBMITTED},
        {"step": "get_questions", "method": "GET", "expected_state": State.SECURITY_QUESTION},
        {"step": "submit_answers", "method": "POST", "expected_state": State.SECURITY_ANSWERED},
        {"step": "reset_password", "method": "POST", "expected_state": State.NEW_PASSWORD_SET},
        {"step": "complete", "method": "POST", "expected_state": State.COMPLETED},
    ],
}


class FlowMapper:
    def __init__(self, timeout: float = 15.0):
        self.timeout = timeout
        self.client = httpx.AsyncClient(timeout=timeout, verify=False)
        self.state_machine = StateMachine()
        self._setup_default_transitions()

    def _setup_default_transitions(self) -> None:
        transitions = [
            Transition(State.INIT, State.EMAIL_SUBMITTED, "email_submitted"),
            Transition(State.EMAIL_SUBMITTED, State.TOKEN_RECEIVED, "token_received"),
            Transition(State.TOKEN_RECEIVED, State.TOKEN_VERIFIED, "token_verified"),
            Transition(State.TOKEN_VERIFIED, State.NEW_PASSWORD_SET, "password_set"),
            Transition(State.NEW_PASSWORD_SET, State.COMPLETED, "completed"),
            Transition(State.EMAIL_SUBMITTED, State.MFA_CHALLENGE, "mfa_required"),
            Transition(State.MFA_CHALLENGE, State.MFA_VERIFIED, "mfa_verified"),
            Transition(State.MFA_VERIFIED, State.NEW_PASSWORD_SET, "password_set"),
            Transition(State.EMAIL_SUBMITTED, State.SECURITY_QUESTION, "security_question"),
            Transition(State.SECURITY_QUESTION, State.SECURITY_ANSWERED, "question_answered"),
            Transition(State.SECURITY_ANSWERED, State.NEW_PASSWORD_SET, "password_set"),
            Transition(State.INIT, State.OAUTH_REDIRECT, "oauth_started"),
            Transition(State.OAUTH_REDIRECT, State.OAUTH_CALLBACK, "oauth_callback"),
            Transition(State.OAUTH_CALLBACK, State.SESSION_ESTABLISHED, "session_created"),
            Transition(State.ANY, State.ERROR, "error_occurred"),
            Transition(State.ANY, State.RATE_LIMITED, "rate_limited"),
        ]
        self.state_machine.add_transitions(transitions)

    async def map_flow(self, endpoints: List[Dict[str, Any]]) -> Dict[str, Any]:
        logger.info("Mapping authentication flow from discovered endpoints")
        flow_type = self._classify_flow(endpoints)
        logger.info(f"Classified as: {flow_type}")
        template = FLOW_TEMPLATES.get(flow_type, FLOW_TEMPLATES["password_reset"])
        steps = await self._execute_flow_steps(endpoints, template)
        discovered_branches = await self._discover_branches(endpoints)
        endpoints_by_role = self._assign_endpoint_roles(endpoints)
        return {
            "flow_type": flow_type,
            "steps": steps,
            "branches": discovered_branches,
            "state_machine": self.state_machine.to_dict(),
            "endpoint_roles": endpoints_by_role,
            "total_steps": len(steps),
            "complexity": self._calculate_complexity(flow_type, endpoints),
        }

    def _classify_flow(self, endpoints: List[Dict[str, Any]]) -> str:
        urls = " ".join(e.get("url", "") for e in endpoints)
        urls_lower = urls.lower()
        if "oauth" in urls_lower or "oidc" in urls_lower or "sso" in urls_lower:
            return "oauth_flow"
        if "mfa" in urls_lower or "2fa" in urls_lower or "totp" in urls_lower:
            return "mfa_reset"
        if "security" in urls_lower or "question" in urls_lower:
            return "security_questions"
        return "password_reset"

    async def _execute_flow_steps(
        self, endpoints: List[Dict[str, Any]], template: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        steps = []
        self.state_machine.reset()
        current_data: Dict[str, Any] = {"email": "test@example.com"}
        for step_def in template:
            step_result = {
                "name": step_def["step"],
                "method": step_def["method"],
                "expected_state": step_def["expected_state"].name,
                "success": False,
                "response_status": None,
                "response_indicators": [],
            }
            candidate = self._find_endpoint_for_step(endpoints, step_def["step"])
            if candidate:
                try:
                    url = candidate["url"]
                    if step_def["method"] == "POST":
                        resp = await self.client.post(url, data=current_data, follow_redirects=False)
                    else:
                        resp = await self.client.get(url, follow_redirects=False)
                    step_result["response_status"] = resp.status_code
                    step_result["response_headers"] = dict(resp.headers)
                    indicators = self.state_machine.discover_branches(
                        {"status": resp.status_code, "headers": dict(resp.headers), "body": resp.text[:500]}
                    )
                    step_result["response_indicators"] = indicators
                    for ind in indicators:
                        self.state_machine.trigger(ind)
                    step_result["success"] = resp.status_code in (200, 201, 302, 301)
                    step_result["redirect_url"] = resp.headers.get("location", "")
                except Exception as e:
                    step_result["error"] = str(e)
            steps.append(step_result)
        return steps

    def _find_endpoint_for_step(
        self, endpoints: List[Dict[str, Any]], step_name: str
    ) -> Optional[Dict[str, Any]]:
        keywords = {
            "submit_email": ["reset", "forgot", "recover", "password"],
            "receive_token": ["token", "verify"],
            "verify_token": ["verify", "confirm", "token"],
            "set_password": ["new-password", "change-password", "reset-password"],
            "confirm": ["complete", "confirm", "done"],
            "initiate_reset": ["reset", "forgot"],
            "mfa_challenge": ["mfa", "2fa", "challenge"],
            "mfa_verify": ["mfa", "verify", "totp"],
            "initiate": ["oauth", "authorize", "sso"],
            "callback": ["callback", "redirect"],
            "get_questions": ["security", "question"],
            "submit_answers": ["answer", "verify"],
        }
        step_keywords = keywords.get(step_name, [step_name])
        scored = []
        for ep in endpoints:
            url = ep.get("url", "").lower()
            score = sum(1 for kw in step_keywords if kw in url)
            if score > 0:
                scored.append((score, ep))
        scored.sort(key=lambda x: x[0], reverse=True)
        return scored[0][1] if scored else None

    async def _discover_branches(self, endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        branches = []
        for ep in endpoints[:10]:
            try:
                url = ep.get("url", "")
                for method in ["GET", "POST"]:
                    resp = await self.client.request(method, url)
                    indicators = self.state_machine.discover_branches(
                        {"status": resp.status_code, "body": resp.text[:500]}
                    )
                    if indicators:
                        branches.append({
                            "url": url,
                            "method": method,
                            "status": resp.status_code,
                            "indicators": indicators,
                        })
            except Exception:
                pass
        return branches

    def _assign_endpoint_roles(self, endpoints: List[Dict[str, Any]]) -> Dict[str, List[str]]:
        roles: Dict[str, List[str]] = {
            "initiation": [],
            "verification": [],
            "credential_update": [],
            "completion": [],
        }
        for ep in endpoints:
            url = ep.get("url", "").lower()
            if any(kw in url for kw in ["reset", "forgot", "recover"]):
                roles["initiation"].append(ep["url"])
            elif any(kw in url for kw in ["verify", "confirm", "token"]):
                roles["verification"].append(ep["url"])
            elif any(kw in url for kw in ["new-password", "change-password"]):
                roles["credential_update"].append(ep["url"])
            elif any(kw in url for kw in ["complete", "done", "success"]):
                roles["completion"].append(ep["url"])
        return roles

    def _calculate_complexity(self, flow_type: str, endpoints: List[Dict[str, Any]]) -> int:
        base = {"password_reset": 3, "mfa_reset": 5, "oauth_flow": 4, "security_questions": 4}
        complexity = base.get(flow_type, 3)
        if len(endpoints) > 20:
            complexity += 1
        if any("mfa" in e.get("url", "").lower() for e in endpoints):
            complexity += 1
        if any("oauth" in e.get("url", "").lower() for e in endpoints):
            complexity += 1
        return complexity
