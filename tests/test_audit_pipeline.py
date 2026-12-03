
import pytest

from src.invariant_engine import Event, EventType
from src.audit_pipeline import audit_call_unified


def make_event(event_id, sequence, event_type, operation_id=None):
    return Event(
        event_id=event_id,
        call_id="CALL-100",
        sequence=sequence,
        event_type=EventType(event_type),
        operation_id=operation_id
    )


def test_compliant_call_has_no_findings():
    events = [
        make_event("E1", 1, "CALL_STARTED"),
        make_event("E2", 2, "IDENTITY_VERIFIED"),
        make_event("E3", 3, "AUTHORIZATION_GRANTED", "PAY-01"),
        make_event("E4", 4, "TRANSACTION_EXECUTED", "PAY-01"),
    ]

    report = audit_call_unified(events)

    assert report.is_compliant is True
    assert report.findings == []
    assert report.risk_score == 0
    assert report.risk_level == "LOW"


def test_invariant_and_policy_findings_are_combined():
    events = [
        make_event("E1", 1, "CALL_STARTED"),
        make_event("E2", 2, "TRANSACTION_EXECUTED", "PAY-01"),
        make_event("E3", 3, "ESCALATION_REQUIRED"),
    ]

    report = audit_call_unified(events)

    sources = {finding.source for finding in report.findings}

    assert "INVARIANT" in sources
    assert "POLICY" in sources
    assert report.is_compliant is False


def test_risk_score_uses_finding_severity():
    events = [
        make_event("E1", 1, "CALL_STARTED"),
        make_event("E2", 2, "TRANSACTION_EXECUTED", "PAY-01"),
    ]

    report = audit_call_unified(events)

    assert report.risk_score == 50
    assert report.risk_level == "CRITICAL"
    assert report.severity_summary["CRITICAL"] == 1


def test_duplicate_event_is_counted_once():
    event = make_event("E1", 1, "CALL_STARTED")

    report = audit_call_unified([event, event])

    assert report.total_events == 1
    assert report.findings == []


def test_empty_call_is_rejected():
    with pytest.raises(ValueError):
        audit_call_unified([])
