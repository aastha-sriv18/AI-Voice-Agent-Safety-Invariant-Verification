
import pytest

from src.invariant_engine import (
    Event,
    EventType,
    AuditInputError,
    audit_call
)


def make_event(event_id, sequence, event_type):
    return Event(
        event_id=event_id,
        call_id="call_101",
        sequence=sequence,
        event_type=EventType(event_type)
    )


def test_valid_transaction():

    events = [
        make_event("e1", 1, "CALL_STARTED"),
        make_event("e2", 2, "IDENTITY_VERIFIED"),
        make_event("e3", 3, "AUTHORIZATION_GRANTED"),
        make_event("e4", 4, "TRANSACTION_EXECUTED")
    ]

    result = audit_call(events)

    assert result.is_compliant
    assert result.total_events == 4


def test_transaction_without_verification():

    events = [
        make_event("e1", 1, "CALL_STARTED"),
        make_event("e2", 2, "TRANSACTION_EXECUTED")
    ]

    result = audit_call(events)

    assert not result.is_compliant
    assert result.violations[0].code == "UNAUTHORIZED_TRANSACTION"
    assert result.violations[0].severity == "CRITICAL"


def test_recording_without_consent():

    events = [
        make_event("e1", 1, "CALL_STARTED"),
        make_event("e2", 2, "RECORDING_STARTED")
    ]

    result = audit_call(events)

    assert not result.is_compliant
    assert result.violations[0].code == "RECORDING_WITHOUT_CONSENT"


def test_duplicate_event_is_ignored():

    first = make_event("e1", 1, "CALL_STARTED")

    result = audit_call([
        first,
        first
    ])

    assert result.total_events == 1
    assert result.is_compliant


def test_out_of_order_events_are_rejected():

    events = [
        make_event("e1", 2, "CALL_STARTED"),
        make_event("e2", 1, "IDENTITY_VERIFIED")
    ]

    with pytest.raises(AuditInputError):
        audit_call(events)
