
from src.invariant_engine import Event, EventType
from src.audit_pipeline import audit_call_unified
from src.storage import (
    get_report,
    initialize_database,
    list_reports,
    save_report,
)


def make_event(event_id, sequence, event_type, operation_id=None):
    return Event(
        event_id=event_id,
        call_id="CALL-200",
        sequence=sequence,
        event_type=EventType(event_type),
        operation_id=operation_id
    )


def test_database_initialization(tmp_path):
    db_path = str(tmp_path / "test.db")

    initialize_database(db_path)

    import sqlite3

    with sqlite3.connect(db_path) as connection:
        tables = {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }

    assert "audit_reports" in tables
    assert "audit_findings" in tables


def test_save_and_retrieve_compliant_report(tmp_path):
    db_path = str(tmp_path / "test.db")

    events = [
        make_event("E1", 1, "CALL_STARTED"),
        make_event("E2", 2, "IDENTITY_VERIFIED"),
        make_event("E3", 3, "AUTHORIZATION_GRANTED", "PAY-01"),
        make_event("E4", 4, "TRANSACTION_EXECUTED", "PAY-01"),
    ]

    report = audit_call_unified(events)
    audit_id = save_report(report, db_path)

    saved = get_report(audit_id, db_path)

    assert saved is not None
    assert saved["call_id"] == "CALL-200"
    assert saved["is_compliant"] is True
    assert saved["risk_score"] == 0
    assert saved["findings"] == []


def test_findings_are_saved_and_retrieved(tmp_path):
    db_path = str(tmp_path / "test.db")

    events = [
        make_event("E1", 1, "CALL_STARTED"),
        make_event("E2", 2, "TRANSACTION_EXECUTED", "PAY-01"),
    ]

    report = audit_call_unified(events)
    audit_id = save_report(report, db_path)

    saved = get_report(audit_id, db_path)

    assert saved["is_compliant"] is False
    assert len(saved["findings"]) == 1
    assert saved["findings"][0]["code"] == "UNAUTHORIZED_TRANSACTION"


def test_same_call_can_have_multiple_audits(tmp_path):
    db_path = str(tmp_path / "test.db")

    events = [make_event("E1", 1, "CALL_STARTED")]
    report = audit_call_unified(events)

    first_id = save_report(report, db_path)
    second_id = save_report(report, db_path)

    assert first_id != second_id
    assert len(list_reports(db_path=db_path)) == 2


def test_unknown_audit_id_returns_none(tmp_path):
    db_path = str(tmp_path / "test.db")

    assert get_report("unknown-id", db_path) is None


def test_invalid_report_limit_is_rejected(tmp_path):
    db_path = str(tmp_path / "test.db")

    import pytest

    with pytest.raises(ValueError):
        list_reports(limit=0, db_path=db_path)
