import json
from dataclasses import dataclass
from pathlib import Path

from src.invariant_engine import Event


VALID_SEVERITIES = {"LOW", "MEDIUM", "HIGH", "CRITICAL"}


@dataclass(frozen=True)
class Policy:
    policy_id: str
    name: str
    enabled: bool
    trigger_event: str
    required_event: str
    severity: str


@dataclass(frozen=True)
class PolicyViolation:
    call_id: str
    event_id: str
    policy_id: str
    code: str
    severity: str
    message: str


class PolicyConfigError(ValueError):
    pass


def load_policies(config_path: str = "configs/policies.json") -> list[Policy]:
    path = Path(config_path)

    if not path.exists():
        raise PolicyConfigError(f"Policy configuration not found: {path}")

    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise PolicyConfigError("Policy configuration contains invalid JSON") from exc

    if not isinstance(data, dict) or not isinstance(data.get("policies"), list):
        raise PolicyConfigError("Configuration must contain a policies list")

    policies = []
    seen_ids = set()

    for item in data["policies"]:
        if not isinstance(item, dict):
            raise PolicyConfigError("Each policy must be a JSON object")

        required_fields = {
            "policy_id", "name", "enabled",
            "trigger_event", "required_event", "severity"
        }

        if not required_fields.issubset(item):
            raise PolicyConfigError("A policy is missing required fields")

        policy_id = item["policy_id"]
        severity = item["severity"]

        if not isinstance(policy_id, str) or not policy_id.strip():
            raise PolicyConfigError("Policy ID must be a non-empty string")

        if policy_id in seen_ids:
            raise PolicyConfigError(f"Duplicate policy ID: {policy_id}")

        if not isinstance(item["enabled"], bool):
            raise PolicyConfigError("Policy enabled must be true or false")

        if severity not in VALID_SEVERITIES:
            raise PolicyConfigError(f"Invalid severity: {severity}")

        for field in ("name", "trigger_event", "required_event"):
            if not isinstance(item[field], str) or not item[field].strip():
                raise PolicyConfigError(f"{field} must be a non-empty string")

        if item["trigger_event"] == item["required_event"]:
            raise PolicyConfigError("Trigger and required events must be different")

        seen_ids.add(policy_id)

        policies.append(
            Policy(
                policy_id=policy_id,
                name=item["name"],
                enabled=item["enabled"],
                trigger_event=item["trigger_event"],
                required_event=item["required_event"],
                severity=severity
            )
        )

    return policies


def evaluate_policies(
    events: list[Event],
    policies: list[Policy]
) -> list[PolicyViolation]:

    violations = []

    for policy in policies:
        if not policy.enabled:
            continue

        for index, event in enumerate(events):
            if event.event_type.value != policy.trigger_event:
                continue

            has_required_event = any(
                later_event.event_type.value == policy.required_event
                for later_event in events[index + 1:]
            )

            if not has_required_event:
                violations.append(
                    PolicyViolation(
                        call_id=event.call_id,
                        event_id=event.event_id,
                        policy_id=policy.policy_id,
                        code="REQUIRED_FOLLOWUP_MISSING",
                        severity=policy.severity,
                        message=(
                            f"Policy '{policy.name}' was triggered, "
                            f"but {policy.required_event} was not recorded afterward"
                        )
                    )
                )

    return violations