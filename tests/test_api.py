
import pytest

from fastapi.testclient import TestClient

from src.main import app
import src.main as main


@pytest.fixture
def client(tmp_path, monkeypatch):
    db_path = str(tmp_path / "api_test.db")

    monkeypatch.setattr(main, "DB_PATH", db_path)

    return TestClient(app)


def test_health_endpoint(client):
    response = client.get("/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"


def test_create_audit(client):
    payload = {
        "events": [
            {
                "event_id": "E1",
                "call_id": "API-001",
                "sequence": 1,
                "event_type": "CALL_STARTED"
            },
            {
                "event_id": "E2",
                "call_id": "API-001",
                "sequence": 2,
                "event_type": "TRANSACTION_EXECUTED",
                "operation_id": "PAY-01"
            }
        ]
    }

    response = client.post("/api/v1/audit", json=payload)

    assert response.status_code == 200

    body = response.json()

    assert body["message"] == "Audit completed"
    assert body["report"]["call_id"] == "API-001"
    assert body["report"]["is_compliant"] is False
    assert len(body["report"]["findings"]) == 1


def test_retrieve_saved_audit(client):
    payload = {
        "events": [
            {
                "event_id": "E1",
                "call_id": "API-002",
                "sequence": 1,
                "event_type": "CALL_STARTED"
            }
        ]
    }

    created = client.post("/api/v1/audit", json=payload)
    audit_id = created.json()["audit_id"]

    response = client.get(f"/api/v1/audits/{audit_id}")

    assert response.status_code == 200
    assert response.json()["call_id"] == "API-002"


def test_list_audits(client):
    payload = {
        "events": [
            {
                "event_id": "E1",
                "call_id": "API-003",
                "sequence": 1,
                "event_type": "CALL_STARTED"
            }
        ]
    }

    client.post("/api/v1/audit", json=payload)

    response = client.get("/api/v1/audits")

    assert response.status_code == 200
    assert len(response.json()["reports"]) == 1


def test_unknown_audit_returns_404(client):
    response = client.get("/api/v1/audits/unknown-id")

    assert response.status_code == 404


def test_invalid_event_type_is_rejected(client):
    payload = {
        "events": [
            {
                "event_id": "E1",
                "call_id": "API-004",
                "sequence": 1,
                "event_type": "UNKNOWN_EVENT"
            }
        ]
    }

    response = client.post("/api/v1/audit", json=payload)

    assert response.status_code == 422


def test_empty_event_list_is_rejected(client):
    response = client.post(
        "/api/v1/audit",
        json={"events": []}
    )

    assert response.status_code == 422
