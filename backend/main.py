from contextlib import asynccontextmanager
import os
import secrets
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, Query, Depends, Header, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field, field_validator

from backend.database import (
    DuplicateReportError,
    initialize_database,
    create_report,
    get_reports,
    get_report,
    get_reputation,
    get_report_statistics,
    get_public_statistics,
    get_scan_statistics,
    get_recent_scans,
    record_scan_activity,
    get_moderation_audit_logs,
    get_moderation_audit_logs_ordered,
    update_report_status
)

from backend.detection.risk_engine import analyze_input
from backend.rate_limiter import (
    check_admin_auth_limit,
    limit_analyze,
    limit_report,
    record_admin_auth_failure,
)
from backend.services.audit_chain import verify_audit_chain
from backend.services.blockchain_service import anchor_audit_event


BASE_DIR = Path(__file__).resolve().parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"


@asynccontextmanager
async def lifespan(app: FastAPI):
    initialize_database()
    yield


app = FastAPI(
    title="ScamShield API",
    description="Scam detection and community reporting platform.",
    version="1.0.0",
    lifespan=lifespan
)

ADMIN_TOKEN = os.getenv("SCAMSHIELD_ADMIN_TOKEN")


def verify_admin(request: Request, x_admin_token: str = Header(default="")):
    if not ADMIN_TOKEN:
        raise HTTPException(
            status_code=503,
            detail="Admin authentication is not configured."
        )

    check_admin_auth_limit(request)

    if not secrets.compare_digest(x_admin_token, ADMIN_TOKEN):
        record_admin_auth_failure(request)
        raise HTTPException(
            status_code=401,
            detail="Invalid admin credentials."
        )

    return True


app.add_middleware(
    CORSMiddleware,
    allow_origins=[
        "http://127.0.0.1:5500",
        "http://localhost:5500"
    ],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PATCH"],
    allow_headers=["Content-Type", "X-Admin-Token"]
)


CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' https://fonts.googleapis.com; "
    "font-src 'self' https://fonts.gstatic.com; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "frame-ancestors 'none'"
)


@app.middleware("http")
async def add_security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers.setdefault("X-Content-Type-Options", "nosniff")
    response.headers.setdefault("X-Frame-Options", "DENY")
    response.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
    response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
    return response


def _is_authenticated_admin(request: Request, x_admin_token: str) -> bool:
    if not x_admin_token:
        return False
    if not ADMIN_TOKEN:
        return False
    check_admin_auth_limit(request)
    if secrets.compare_digest(x_admin_token, ADMIN_TOKEN):
        return True
    record_admin_auth_failure(request)
    raise HTTPException(
        status_code=401,
        detail="Invalid admin credentials."
    )


def _sanitize_public_report(report: dict) -> dict:
    """
    Public visibility policy:
    - CONFIRMED reports: publicly visible.
    - PENDING reports: target_value and reason redacted until moderated.
    - REJECTED reports: excluded from public endpoints.
    """
    if report.get("status") == "CONFIRMED":
        return report
    sanitized = dict(report)
    sanitized["target_value"] = None
    sanitized["reason"] = "Pending moderation review"
    return sanitized


class AnalysisRequest(BaseModel):
    input_type: Literal["url", "message", "phone"]
    value: str = Field(min_length=1, max_length=5000)


class ReportRequest(BaseModel):
    input_type: Literal["url", "message", "phone"]
    value: str = Field(min_length=1, max_length=5000)
    reason: str = Field(min_length=5, max_length=500)

    @field_validator("reason")
    @classmethod
    def validate_reason(cls, value: str) -> str:
        stripped = value.strip()
        if len(stripped) < 5:
            raise ValueError("Reason must be at least 5 non-whitespace characters.")
        return stripped


@app.get("/api/health")
def health_check():
    return {
        "status": "healthy",
        "application": "ScamShield",
        "version": "1.0.0"
    }


@app.post("/api/analyze", dependencies=[Depends(limit_analyze)])
def analyze(request: AnalysisRequest):
    result = analyze_input(
        request.input_type,
        request.value
    )

    if result.get("valid"):
        try:
            record_scan_activity(
                input_type=request.input_type,
                value=request.value,
                risk_score=result.get("risk_score"),
                risk_level=result.get("risk_level", "UNKNOWN"),
            )
        except Exception:
            # Scan persistence must not break detection or leak internal DB details.
            pass

    return result


@app.post("/api/reports", status_code=201, dependencies=[Depends(limit_report)])
def submit_report(request: ReportRequest):

    result = analyze_input(
        request.input_type,
        request.value
    )

    if not result.get("valid"):
        raise HTTPException(
            status_code=400,
            detail="Cannot submit a report for invalid input."
        )

    try:
        report = create_report(
            request.input_type,
            request.value,
            request.reason
        )
    except DuplicateReportError as exc:
        raise HTTPException(
            status_code=409,
            detail=str(exc)
        ) from exc

    return {
        "success": True,
        "message": "Report submitted successfully.",
        "report": report
    }


@app.get("/api/statistics/public")
def public_statistics():
    return get_public_statistics()


@app.get("/api/statistics/scans")
def scan_statistics():
    return get_scan_statistics()


@app.get("/api/scans/recent")
def recent_scans(limit: int = Query(default=20, ge=1, le=50)):
    scans = get_recent_scans(limit=limit)
    return {
        "total": len(scans),
        "scans": scans,
    }


@app.get("/api/reports")
def list_reports(
    request: Request,
    limit: int = Query(default=50, ge=1, le=100),
    status: Literal["PENDING", "CONFIRMED", "REJECTED"] | None = Query(default=None),
    input_type: Literal["url", "phone", "message"] | None = Query(default=None),
    x_admin_token: str = Header(default=""),
):
    is_admin = _is_authenticated_admin(request, x_admin_token)
    if not is_admin and status == "REJECTED":
        return {"total": 0, "reports": []}

    reports = get_reports(
        limit=limit,
        status=status,
        input_type=input_type,
        include_rejected=is_admin,
    )
    if not is_admin:
        reports = [_sanitize_public_report(report) for report in reports]

    return {
        "total": len(reports),
        "reports": reports
    }


@app.get("/api/reports/{report_id}")
def retrieve_report(
    report_id: int,
    request: Request,
    x_admin_token: str = Header(default=""),
):
    is_admin = _is_authenticated_admin(request, x_admin_token)
    report = get_report(report_id)

    if not report or (not is_admin and report.get("status") == "REJECTED"):
        raise HTTPException(
            status_code=404,
            detail="Report not found."
        )

    return report if is_admin else _sanitize_public_report(report)


@app.get("/api/admin/reports")
def admin_list_reports(
    limit: int = Query(default=100, ge=1, le=100),
    status: Literal["PENDING", "CONFIRMED", "REJECTED"] | None = Query(default=None),
    input_type: Literal["url", "phone", "message"] | None = Query(default=None),
    authenticated: bool = Depends(verify_admin),
):
    reports = get_reports(
        limit=limit,
        status=status,
        input_type=input_type,
        include_rejected=True,
    )
    return {
        "total": len(reports),
        "reports": reports,
    }


@app.get("/api/reputation/{input_type}")
def check_reputation(
    input_type: Literal["url", "phone", "message"],
    value: str = Query(min_length=1, max_length=5000)
):
    result = analyze_input(input_type, value)

    if not result.get("valid"):
        raise HTTPException(
            status_code=400,
            detail="Invalid input."
        )

    return get_reputation(input_type, value)


@app.patch("/api/admin/reports/{report_id}")
def moderate_report(
    report_id: int,
    status: Literal["CONFIRMED", "REJECTED"],
    authenticated: bool = Depends(verify_admin)
):
    report = get_report(report_id)

    if not report:
        raise HTTPException(
            status_code=404,
            detail="Report not found."
        )

    if report["status"] != "PENDING":
        raise HTTPException(
            status_code=409,
            detail="Only pending reports can be moderated."
        )

    updated_report = update_report_status(
        report_id,
        status
    )

    return {
        "success": True,
        "message": f"Report {status.lower()} successfully.",
        "report": updated_report
    }


@app.get("/api/admin/statistics")
def admin_statistics(
    authenticated: bool = Depends(verify_admin)
):
    return get_report_statistics()


@app.get("/api/admin/audit-logs")
def admin_audit_logs(
    limit: int = Query(default=100, ge=1, le=500),
    authenticated: bool = Depends(verify_admin)
):
    logs = get_moderation_audit_logs(limit)
    verification = verify_audit_chain(get_moderation_audit_logs_ordered())
    return {
        "total": len(logs),
        "audit_logs": logs,
        "chain_verification": verification,
    }


@app.post("/api/admin/audit-logs/verify")
def verify_admin_audit_logs(
    authenticated: bool = Depends(verify_admin)
):
    return verify_audit_chain(get_moderation_audit_logs_ordered())


@app.post("/api/admin/audit-logs/{event_id}/anchor")
def anchor_admin_audit_log(
    event_id: int,
    authenticated: bool = Depends(verify_admin)
):
    result = anchor_audit_event(event_id)
    if result.get("status") == "NOT_FOUND":
        raise HTTPException(
            status_code=404,
            detail="Audit event not found."
        )
    return result


if FRONTEND_DIR.exists():
    app.mount(
        "/",
        StaticFiles(directory=str(FRONTEND_DIR), html=True),
        name="frontend"
    )
