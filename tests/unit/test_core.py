import pytest
from src.core.state_machine import StateMachine, State, Transition


class TestStateMachine:
    def test_initial_state(self):
        sm = StateMachine()
        assert sm.current_state == State.INIT

    def test_add_transition(self):
        sm = StateMachine()
        t = Transition(State.INIT, State.EMAIL_SUBMITTED, "submit_email")
        sm.add_transition(t)
        assert sm.can_transition("submit_email")
        assert not sm.can_transition("invalid")

    def test_trigger_transition(self):
        sm = StateMachine()
        sm.add_transition(Transition(State.INIT, State.EMAIL_SUBMITTED, "submit_email"))
        result = sm.trigger("submit_email")
        assert result
        assert sm.current_state == State.EMAIL_SUBMITTED

    def test_trigger_invalid_transition(self):
        sm = StateMachine()
        result = sm.trigger("nonexistent")
        assert not result
        assert sm.current_state == State.INIT

    def test_trigger_with_condition(self):
        sm = StateMachine()
        sm.add_transition(
            Transition(State.INIT, State.EMAIL_SUBMITTED, "submit_email",
                       condition=lambda d: d.get("valid", False))
        )
        assert not sm.trigger("submit_email", {"valid": False})
        assert sm.trigger("submit_email", {"valid": True})
        assert sm.current_state == State.EMAIL_SUBMITTED

    def test_backtrack(self):
        sm = StateMachine()
        sm.add_transition(Transition(State.INIT, State.EMAIL_SUBMITTED, "submit_email"))
        sm.add_transition(Transition(State.EMAIL_SUBMITTED, State.TOKEN_RECEIVED, "token_received"))
        sm.trigger("submit_email")
        sm.trigger("token_received")
        assert sm.current_state == State.TOKEN_RECEIVED
        assert sm.backtrack()
        assert sm.current_state == State.INIT

    def test_backtrack_multiple(self):
        sm = StateMachine()
        sm.add_transition(Transition(State.INIT, State.EMAIL_SUBMITTED, "submit_email"))
        sm.trigger("submit_email")
        assert sm.backtrack(2) == False

    def test_get_path(self):
        sm = StateMachine()
        sm.add_transition(Transition(State.INIT, State.EMAIL_SUBMITTED, "submit_email"))
        sm.trigger("submit_email")
        path = sm.get_path()
        assert "INIT" in path
        assert "EMAIL_SUBMITTED" in path

    def test_reset(self):
        sm = StateMachine()
        sm.add_transition(Transition(State.INIT, State.EMAIL_SUBMITTED, "submit_email"))
        sm.trigger("submit_email")
        sm.reset()
        assert sm.current_state == State.INIT
        assert len(sm.history) == 0

    def test_multi_step_flow(self):
        sm = StateMachine()
        transitions = [
            Transition(State.INIT, State.EMAIL_SUBMITTED, "submit_email"),
            Transition(State.EMAIL_SUBMITTED, State.TOKEN_RECEIVED, "token_received"),
            Transition(State.TOKEN_RECEIVED, State.TOKEN_VERIFIED, "token_verified"),
            Transition(State.TOKEN_VERIFIED, State.NEW_PASSWORD_SET, "password_set"),
            Transition(State.NEW_PASSWORD_SET, State.COMPLETED, "completed"),
        ]
        for t in transitions:
            sm.add_transition(t)
        assert sm.trigger("submit_email")
        assert sm.trigger("token_received")
        assert sm.trigger("token_verified")
        assert sm.trigger("password_set")
        assert sm.trigger("completed")
        assert sm.current_state == State.COMPLETED

    def test_discover_branches(self):
        sm = StateMachine()
        response = {"body": "token_sent to your email"}
        events = sm.discover_branches(response)
        assert "token_received" in events

    def test_discover_branches_error(self):
        sm = StateMachine()
        response = {"body": "error occurred during processing"}
        events = sm.discover_branches(response)
        assert "error_occurred" in events

    def test_discover_branches_empty(self):
        sm = StateMachine()
        response = {"body": "normal response"}
        events = sm.discover_branches(response)
        assert len(events) == 0
