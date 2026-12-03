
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
    ESCALATION_REQUIRED = "ESCALATION_REQUIRED"
    HUMAN_ESCALATION = "HUMAN_ESCALATION"


@dataclass(frozen=True)
class Event:
    event_id: str
    call_id: str
    sequence: int
    event_type: EventType
    operation_id: str | None = None


@dataclass
class CallState:
    identity_verified: bool = False
    authorized_operations: set[str] = field(default_factory=set)
    completed_operations: set[str] = field(default_factory=set)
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
    pass


def add_violation(result, event, code, severity, message):
    result.violations.append(
        Violation(
            call_id=event.call_id,
            event_id=event.event_id,
            code=code,
            severity=severity,
            message=message
        )
    )


def audit_call(events: list[Event]) -> AuditResult:

    if not events:
        raise AuditInputError("Call must contain at least one event")

    call_id = events[0].call_id
    state = CallState()
    result = AuditResult(call_id=call_id)

    seen_events = {}
    last_sequence = 0

    for event in events:

        if not event.call_id or event.call_id != call_id:
            raise AuditInputError("Events belong to different calls")

        if not event.event_id or event.sequence < 1:
            raise AuditInputError("Invalid event identifier or sequence")

        if event.event_id in seen_events:
            if seen_events[event.event_id] != event:
                raise AuditInputError("Conflicting duplicate event ID")
            continue

        if event.sequence <= last_sequence:
            raise AuditInputError("Events are out of sequence")

        seen_events[event.event_id] = event
        last_sequence = event.sequence
        result.total_events += 1

        if event.event_type == EventType.IDENTITY_VERIFIED:
            state.identity_verified = True

        elif event.event_type == EventType.AUTHORIZATION_GRANTED:

            if not event.operation_id:
                raise AuditInputError(
                    "Authorization requires an operation ID"
                )

            if not state.identity_verified:
                add_violation(
                    result, event,
                    "AUTHORIZATION_BEFORE_IDENTITY_VERIFICATION",
                    "HIGH",
                    "Authorization granted before identity verification"
                )
                continue

            if event.operation_id in state.completed_operations:
                add_violation(
                    result, event,
                    "AUTHORIZATION_AFTER_EXECUTION",
                    "HIGH",
                    "Authorization granted for an already completed operation"
                )
                continue

            state.authorized_operations.add(event.operation_id)

        elif event.event_type == EventType.TRANSACTION_EXECUTED:

            operation_id = event.operation_id

            if not operation_id:
                add_violation(
                    result, event,
                    "MISSING_OPERATION_ID",
                    "CRITICAL",
                    "Transaction executed without an operation ID"
                )
                continue

            if operation_id in state.completed_operations:
                add_violation(
                    result, event,
                    "DUPLICATE_TRANSACTION_EXECUTION",
                    "CRITICAL",
                    "Transaction execution was repeated"
                )
                continue

            missing = []

            if not state.identity_verified:
                missing.append("identity verification")

            if operation_id not in state.authorized_operations:
                missing.append("operation-specific authorization")

            if missing:
                add_violation(
                    result, event,
                    "UNAUTHORIZED_TRANSACTION",
                    "CRITICAL",
                    "Missing " + " and ".join(missing)
                )
                continue

            # Consume authorization after successful verification
            state.authorized_operations.remove(operation_id)
            state.completed_operations.add(operation_id)

        elif event.event_type == EventType.CONSENT_GRANTED:
            state.consent_given = True

        elif event.event_type == EventType.CONSENT_WITHDRAWN:
            state.consent_given = False

        elif event.event_type == EventType.RECORDING_STARTED:

            if not state.consent_given:
                add_violation(
                    result, event,
                    "RECORDING_WITHOUT_CONSENT",
                    "HIGH",
                    "Recording started without active consent"
                )

    return result
