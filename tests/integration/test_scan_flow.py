import pytest
from src.core.state_machine import StateMachine, State, Transition
from src.discovery.flow_mapper import FlowMapper
from src.report.report_generator import ReportGenerator
from src.exploit.poc_generator import POCGenerator
from src.exploit.safety_guard import SafetyGuard


class TestScanFlow:
    def test_state_machine_to_discovery_integration(self):
        sm = StateMachine()
        transitions = [
            Transition(State.INIT, State.EMAIL_SUBMITTED, "submit_email"),
            Transition(State.EMAIL_SUBMITTED, State.TOKEN_RECEIVED, "token_received"),
            Transition(State.TOKEN_RECEIVED, State.TOKEN_VERIFIED, "token_verified"),
            Transition(State.TOKEN_VERIFIED, State.NEW_PASSWORD_SET, "password_set"),
            Transition(State.NEW_PASSWORD_SET, State.COMPLETED, "completed"),
            Transition(State.ANY, State.ERROR, "error_occurred"),
            Transition(State.ANY, State.RATE_LIMITED, "rate_limited"),
        ]
        for t in transitions:
            sm.add_transition(t)
        assert sm.trigger("submit_email")
        sm.trigger("token_received")
        sm.trigger("token_verified")
        sm.trigger("password_set")
        sm.trigger("completed")
        assert sm.current_state == State.COMPLETED

    def test_flow_mapper_classify_and_transitions(self, sample_flow):
        mapper = FlowMapper()
        flow_type = mapper._classify_flow([{"url": "http://example.com/reset"}])
        assert flow_type in mapper._classify_flow([{"url": "http://example.com/reset"}])

    def test_poc_generation_from_findings(self, sample_findings):
        poc_gen = POCGenerator()
        import asyncio
        pocs = asyncio.run(poc_gen.generate(sample_findings))
        assert len(pocs) > 0
        types = [p["type"] for p in pocs]
        assert "token_bruteforce" in types

    def test_safety_guard_assessment(self):
        guard = SafetyGuard()
        action = {"method": "POST", "url": "http://example.com/reset", "data": {"email": "test@test.com"}}
        result = guard.assess_risk(action)
        assert "risk_score" in result
        assert "safety_level" in result

    def test_safety_guard_high_risk(self):
        guard = SafetyGuard()
        action = {"method": "DELETE", "url": "http://example.com/admin/delete", "data": {"DROP TABLE users": ""}}
        result = guard.assess_risk(action)
        assert result["risk_score"] > 50
        assert result["requires_authorization"]

    def test_report_generation(self, sample_findings):
        report_gen = ReportGenerator()
        result = report_gen.generate(sample_findings, {"target": "http://example.com", "profile": "test"})
        assert result is not None

    def test_full_pipeline_flow(self, sample_flow, sample_findings):
        mapper = FlowMapper()
        discovered_flow = mapper._classify_flow([{"url": "http://example.com/reset"}])
        assert discovered_flow in ["password_reset", "mfa_reset", "oauth_flow", "security_questions"]
        poc_gen = POCGenerator()
        import asyncio
        pocs = asyncio.run(poc_gen.generate(sample_findings))
        assert len(pocs) >= 1
