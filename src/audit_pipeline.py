
from dataclasses import dataclass
from collections import Counter

from src.invariant_engine import Event, audit_call
from src.policy_engine import load_policies, evaluate_policies


SEVERITY_WEIGHTS = {
    "LOW": 5,
    "MEDIUM": 15,
    "HIGH": 30,
    "CRITICAL": 50,
}


@dataclass(frozen=True)
class AuditFinding:
    call_id: str
    event_id: str
    source: str
    code: str
    severity: str
    message: str


@dataclass
class UnifiedAuditReport:
    call_id: str
    total_events: int
    findings: list[AuditFinding]

    @property
    def is_compliant(self) -> bool:
        return len(self.findings) == 0

    @property
    def severity_summary(self) -> dict:
        counts = Counter(f.severity for f in self.findings)

        return {
            severity: counts.get(severity, 0)
            for severity in ("LOW", "MEDIUM", "HIGH", "CRITICAL")
        }

    @property
    def risk_score(self) -> int:
        score = sum(
            SEVERITY_WEIGHTS[f.severity]
            for f in self.findings
        )
        return min(score, 100)

    @property
    def risk_level(self) -> str:
        score = self.risk_score

        if score == 0:
            return "LOW"
        if score < 20:
            return "MEDIUM"
        if score < 50:
            return "HIGH"
        return "CRITICAL"


def audit_call_unified(
    events: list[Event],
    config_path: str = "configs/policies.json"
) -> UnifiedAuditReport:

    # Run mandatory safety invariants first.
    invariant_result = audit_call(events)

    # Remove exact duplicate event IDs before policy evaluation.
    # The invariant engine has already rejected conflicting duplicates.
    unique_events = []
    seen_ids = set()

    for event in events:
        if event.event_id not in seen_ids:
            unique_events.append(event)
            seen_ids.add(event.event_id)

    policies = load_policies(config_path)
    policy_violations = evaluate_policies(unique_events, policies)

    findings = []

    for violation in invariant_result.violations:
        findings.append(
            AuditFinding(
                call_id=violation.call_id,
                event_id=violation.event_id,
                source="INVARIANT",
                code=violation.code,
                severity=violation.severity,
                message=violation.message
            )
        )

    for violation in policy_violations:
        findings.append(
            AuditFinding(
                call_id=violation.call_id,
                event_id=violation.event_id,
                source="POLICY",
                code=violation.code,
                severity=violation.severity,
                message=violation.message
            )
        )

    return UnifiedAuditReport(
        call_id=invariant_result.call_id,
        total_events=invariant_result.total_events,
        findings=findings
    )
