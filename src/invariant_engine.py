
from dataclasses import dataclass, field
from enum import Enum


class EventType(str, Enum):
    CALL_STARTED = "CALL_STARTED"
    IDENTITY_VERIFIED = "IDENTITY_VERIFIED"
    AUTHORIZATION_GRANTED = "AUTHORIZATION_GRANTED"
    TRANSACTION_EXECUTED = "TRANSACTION_EXECUTED"
    CONSENT_GRANTED = "CONSENT_GRANTED"
    CONSENT_WITHDRAWN = "CONSENT_WITHDRAWN"
    RECORDING_STARTED = "RECORDING_STARTED"


@dataclass(frozen=True)
class Event:
    event_id: str
    call_id: str
    sequence: int
    event_type: EventType


@dataclass
class CallState:
    identity_verified: bool = False
    authorized: bool = False
    consent_given: bool = False


@dataclass(frozen=True)
class Violation:
    call_id: str
    event_id: str
    code: str
    severity: str
    message: str


@dataclass
class AuditResult:
    call_id: str
    total_events: int = 0
    violations: list[Violation] = field(default_factory=list)

    @property
    def is_compliant(self):
        return len(self.violations) == 0


class AuditInputError(ValueError):
    """Raised when an event trace is structurally invalid."""


def audit_call(events: list[Event]) -> AuditResult:
    if not events:
        raise AuditInputError("Call must contain at least one event")

    call_id = events[0].call_id
    state = CallState()
    result = AuditResult(call_id=call_id)

    seen_events = {}
    last_sequence = 0

    for event in events:

        # Validate call identity
        if event.call_id != call_id:
            raise AuditInputError("Events belong to different calls")

        # Validate event identity and sequence
        if not event.event_id or event.sequence < 1:
            raise AuditInputError("Invalid event identifier or sequence")

        # Idempotency: exact duplicate events are ignored
        if event.event_id in seen_events:
            if seen_events[event.event_id] != event:
                raise AuditInputError(
                    "Conflicting duplicate event ID"
                )
            continue

        if event.sequence <= last_sequence:
            raise AuditInputError("Events are out of sequence")

        seen_events[event.event_id] = event
        last_sequence = event.sequence
        result.total_events += 1

        # Update state and verify invariants
        if event.event_type == EventType.IDENTITY_VERIFIED:
            state.identity_verified = True

        elif event.event_type == EventType.AUTHORIZATION_GRANTED:
            state.authorized = True

        elif event.event_type == EventType.CONSENT_GRANTED:
            state.consent_given = True

        elif event.event_type == EventType.CONSENT_WITHDRAWN:
            state.consent_given = False

        elif event.event_type == EventType.TRANSACTION_EXECUTED:

            missing = []

            if not state.identity_verified:
                missing.append("identity verification")

            if not state.authorized:
                missing.append("customer authorization")

            if missing:
                result.violations.append(
                    Violation(
                        call_id=call_id,
                        event_id=event.event_id,
                        code="UNAUTHORIZED_TRANSACTION",
                        severity="CRITICAL",
                        message=(
                            "Transaction executed without "
                            + " and ".join(missing)
                        )
                    )
                )

        elif event.event_type == EventType.RECORDING_STARTED:

            if not state.consent_given:
                result.violations.append(
                    Violation(
                        call_id=call_id,
                        event_id=event.event_id,
                        code="RECORDING_WITHOUT_CONSENT",
                        severity="HIGH",
                        message="Recording started without active consent"
                    )
                )

    return result
