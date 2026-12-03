
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from src.invariant_engine import Event, EventType, AuditInputError
from src.policy_engine import PolicyConfigError
from src.audit_pipeline import audit_call_unified
from src.storage import save_report, get_report, list_reports


DB_PATH = "data/voxguard.db"
POLICY_CONFIG_PATH = "configs/policies.json"

app = FastAPI(
    title="VoxGuard API",
    description="AI voice-agent safety and invariant verification platform",
    version="1.0.0"
)


class EventInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    event_id: str = Field(min_length=1, max_length=128)
    call_id: str = Field(min_length=1, max_length=128)
    sequence: int = Field(ge=1)
    event_type: EventType
    operation_id: str | None = Field(default=None, max_length=128)


class AuditRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    events: list[EventInput] = Field(min_length=1, max_length=10000)


@app.get("/")
def root():
    return {
        "name": "VoxGuard",
        "description": "AI Voice Agent Safety & Invariant Verification",
        "status": "running",
        "docs": "/docs"
    }


@app.get("/health")
def health():
    return {"status": "healthy"}


@app.post("/api/v1/audit")
def create_audit(request: AuditRequest):

    events = [
        Event(
            event_id=item.event_id,
            call_id=item.call_id,
            sequence=item.sequence,
            event_type=item.event_type,
            operation_id=item.operation_id
        )
        for item in request.events
    ]

    try:
        report = audit_call_unified(
            events,
            config_path=POLICY_CONFIG_PATH
        )

        audit_id = save_report(report, DB_PATH)

        saved_report = get_report(audit_id, DB_PATH)

        return {
            "message": "Audit completed",
            "audit_id": audit_id,
            "report": saved_report
        }

    except AuditInputError as exc:
        raise HTTPException(status_code=422, detail=str(exc))

    except PolicyConfigError as exc:
        raise HTTPException(
            status_code=500,
            detail=f"Policy configuration error: {exc}"
        )


@app.get("/api/v1/audits")
def get_audits(
    limit: int = Query(default=50, ge=1, le=500)
):
    return {
        "reports": list_reports(limit=limit, db_path=DB_PATH)
    }


@app.get("/api/v1/audits/{audit_id}")
def get_audit(audit_id: str):
    report = get_report(audit_id, DB_PATH)

    if report is None:
        raise HTTPException(
            status_code=404,
            detail="Audit report not found"
        )

    return report
