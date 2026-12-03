import json

import pytest

from src.invariant_engine import Event, EventType
from src.policy_engine import (
    PolicyConfigError,
    evaluate_policies,
    load_policies,
)


def make_event(event_id, sequence, event_type):
    return Event(
        event_id=event_id,
        call_id="CALL-001",
        sequence=sequence,
        event_type=EventType(event_type)
    )


def test_escalation_followed_by_human_escalation():
    policies = load_policies()

    events = [
        make_event("E1", 1, "ESCALATION_REQUIRED"),
        make_event("E2", 2, "HUMAN_ESCALATION"),
    ]

    assert evaluate_policies(events, policies) == []


def test_missing_human_escalation_is_flagged():
    policies = load_policies()

    events = [
        make_event("E1", 1, "CALL_STARTED"),
        make_event("E2", 2, "ESCALATION_REQUIRED"),
    ]

    violations = evaluate_policies(events, policies)

    assert len(violations) == 1
    assert violations[0].code == "REQUIRED_FOLLOWUP_MISSING"
    assert violations[0].event_id == "E2"
    assert violations[0].severity == "HIGH"


def test_disabled_policy_is_skipped(tmp_path):
    config = {
        "policies": [{
            "policy_id": "POL003",
            "name": "Human Escalation Required",
            "enabled": False,
            "trigger_event": "ESCALATION_REQUIRED",
            "required_event": "HUMAN_ESCALATION",
            "severity": "HIGH"
        }]
    }

    config_file = tmp_path / "policies.json"
    config_file.write_text(json.dumps(config), encoding="utf-8")

    policies = load_policies(str(config_file))
    events = [make_event("E1", 1, "ESCALATION_REQUIRED")]

    assert evaluate_policies(events, policies) == []


def test_invalid_severity_is_rejected(tmp_path):
    config = {
        "policies": [{
            "policy_id": "POL004",
            "name": "Test Policy",
            "enabled": True,
            "trigger_event": "ESCALATION_REQUIRED",
            "required_event": "HUMAN_ESCALATION",
            "severity": "URGENT"
        }]
    }

    config_file = tmp_path / "policies.json"
    config_file.write_text(json.dumps(config), encoding="utf-8")

    with pytest.raises(PolicyConfigError):
        load_policies(str(config_file))