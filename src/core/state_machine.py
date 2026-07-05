import json
import logging
import uuid
from dataclasses import dataclass, field
from enum import Enum, auto
from typing import Any, Callable, Dict, List, Optional, Set, Tuple

logger = logging.getLogger(__name__)


class State(Enum):
    INIT = auto()
    EMAIL_SUBMITTED = auto()
    TOKEN_RECEIVED = auto()
    TOKEN_VERIFIED = auto()
    NEW_PASSWORD_SET = auto()
    PASSWORD_CONFIRMED = auto()
    MFA_CHALLENGE = auto()
    MFA_VERIFIED = auto()
    SECURITY_QUESTION = auto()
    SECURITY_ANSWERED = auto()
    OAUTH_REDIRECT = auto()
    OAUTH_CALLBACK = auto()
    BIOMETRIC_CHALLENGE = auto()
    BIOMETRIC_VERIFIED = auto()
    SESSION_ESTABLISHED = auto()
    ERROR = auto()
    RATE_LIMITED = auto()
    LOCKED_OUT = auto()
    COMPLETED = auto()
    UNKNOWN = auto()
    ANY = auto()


@dataclass
class Transition:
    from_state: State
    to_state: State
    trigger: str
    condition: Optional[Callable[[Dict[str, Any]], bool]] = None
    data: Dict[str, Any] = field(default_factory=dict)


class StateMachine:
    def __init__(self):
        self.current_state: State = State.INIT
        self.transitions: Dict[Tuple[State, str], Transition] = {}
        self.history: List[Tuple[State, str, float]] = []
        self.context: Dict[str, Any] = {}
        self.branching_paths: List[List[State]] = []
        self._session_id: str = str(uuid.uuid4())

    def add_transition(self, transition: Transition) -> None:
        key = (transition.from_state, transition.trigger)
        self.transitions[key] = transition

    def add_transitions(self, transitions: List[Transition]) -> None:
        for t in transitions:
            self.add_transition(t)

    def trigger(self, event: str, data: Optional[Dict[str, Any]] = None) -> bool:
        import time
        key = (self.current_state, event)
        transition = self.transitions.get(key)
        if not transition:
            any_key = (State.ANY, event)
            transition = self.transitions.get(any_key)
        if not transition:
            logger.debug(f"No transition for state={self.current_state} event={event}")
            return False
        if transition.condition and not transition.condition(data or {}):
            return False
        self.history.append((self.current_state, event, time.time()))
        if data:
            self.context.update(data)
        self.current_state = transition.to_state
        logger.info(f"State transition: {transition.from_state.name} -> {transition.to_state.name} via {event}")
        return True

    def can_transition(self, event: str) -> bool:
        key = (self.current_state, event)
        any_key = (State.ANY, event)
        return key in self.transitions or any_key in self.transitions

    def backtrack(self, steps: int = 1) -> bool:
        if len(self.history) < steps:
            return False
        for _ in range(steps):
            self.history.pop()
        if self.history:
            last_state, _, _ = self.history[-1]
            self.current_state = last_state
            return True
        return False

    def reset(self) -> None:
        self.current_state = State.INIT
        self.history.clear()
        self.context.clear()

    def get_path(self) -> List[str]:
        return [s.name for s, _, _ in self.history] + [self.current_state.name]

    def discover_branches(self, response: Dict[str, Any]) -> List[str]:
        possible_events = []
        triggers_map = {
            "token_sent": "token_received",
            "email_verified": "token_verified",
            "mfa_required": "mfa_started",
            "security_question": "question_presented",
            "oauth_redirect": "oauth_initiated",
            "error": "error_occurred",
            "rate_limited": "rate_limited",
            "success": "completed",
        }
        content = json.dumps(response).lower()
        for keyword, event in triggers_map.items():
            if keyword in content:
                possible_events.append(event)
        return possible_events

    def to_dict(self) -> Dict[str, Any]:
        return {
            "session_id": self._session_id,
            "current_state": self.current_state.name,
            "history": [
                {"state": s.name, "event": e, "timestamp": t}
                for s, e, t in self.history
            ],
            "path": self.get_path(),
            "context_keys": list(self.context.keys()),
            "branching_paths": [[s.name for s in path] for path in self.branching_paths],
        }

    def visualize(self) -> str:
        lines = ["State Machine Visualization", "=" * 40]
        lines.append(f"Current: {self.current_state.name}")
        lines.append(f"Session: {self._session_id[:8]}...")
        lines.append("")
        lines.append("Path:")
        for i, (state, event, ts) in enumerate(self.history):
            lines.append(f"  {i}. {state.name} --[{event}]-->")
        lines.append(f"  {len(self.history)}. {self.current_state.name} (current)")
        lines.append("")
        lines.append(f"Available transitions from {self.current_state.name}:")
        for (from_s, trig), trans in self.transitions.items():
            if from_s == self.current_state:
                lines.append(f"  --[{trig}]--> {trans.to_state.name}")
        return "\n".join(lines)
