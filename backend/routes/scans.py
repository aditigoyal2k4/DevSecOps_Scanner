
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel, HttpUrl
from sqlalchemy.orm import Session
from backend.models.finding import Finding
from backend.services.scan_service import execute_scan
from backend.database import get_db
from backend.models.user import User
from backend.models.scan import Scan
from backend.routes.auth import get_current_user
from backend.services.github_service import validate_github_url
from backend.services.ai_service import get_fix_advice

router = APIRouter(prefix="/scans", tags=["Security Scans"])


class ScanRequest(BaseModel):
    repo_url: HttpUrl


@router.post("/validate")
def validate_repository(
    data: ScanRequest,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Validate the GitHub URL
    repo_url = validate_github_url(str(data.repo_url))

    # Create a new scan record
    new_scan = Scan(
        user_id=current_user.id,
        repo_url=repo_url,
        status="pending"
    )

    # Save it in PostgreSQL
    db.add(new_scan)
    db.commit()
    db.refresh(new_scan)

    return {
        "message": "Scan request saved successfully",
        "scan_id": new_scan.id,
        "repository": new_scan.repo_url,
        "status": new_scan.status,
        "user": current_user.username
    }


@router.post("/{scan_id}/run")
def run_security_scan(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Find the scan and verify ownership
    scan = db.query(Scan).filter(
        Scan.id == scan_id,
        Scan.user_id == current_user.id
    ).first()

    if not scan:
        raise HTTPException(
            status_code=404,
            detail="Scan not found"
        )

    # Only pending scans can be executed
    if scan.status != "pending":
        raise HTTPException(
            status_code=400,
            detail="Scan is not pending"
        )

    try:
        result = execute_scan(scan_id, db)

        return {
            "message": "Security scan completed successfully",
            **result
        }

    except Exception:
        raise HTTPException(
            status_code=500,
            detail="Security scan failed. Check server logs."
        )


@router.get("/{scan_id}/results")
def get_scan_results(
    scan_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Verify that the scan belongs to the logged-in user
    scan = db.query(Scan).filter(
        Scan.id == scan_id,
        Scan.user_id == current_user.id
    ).first()

    if not scan:
        raise HTTPException(
            status_code=404,
            detail="Scan not found"
        )

    # Retrieve findings for this scan
    findings = db.query(Finding).filter(
        Finding.scan_id == scan_id
    ).all()

    return {
        "scan_id": scan.id,
        "repository": scan.repo_url,
        "status": scan.status,
        "total_findings": len(findings),
        "findings": [
            {
                "id": item.id,
                "title": item.title,
                "severity": item.severity,
                "description": item.description,
                "file_path": item.file_path,
                "line_number": item.line_number,
                "scanner": item.scanner
            }
            for item in findings
        ]
    }


@router.post("/findings/{finding_id}/advice")
def get_finding_advice(
    finding_id: int,
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    # Find the vulnerability and verify scan ownership
    finding = db.query(Finding).join(Scan).filter(
        Finding.id == finding_id,
        Scan.user_id == current_user.id
    ).first()

    if not finding:
        raise HTTPException(
            status_code=404,
            detail="Finding not found"
        )

    # Prepare finding information for Gemini
    finding_data = {
        "title": finding.title,
        "severity": finding.severity,
        "description": finding.description,
        "file_path": finding.file_path,
        "line_number": finding.line_number,
        "scanner": finding.scanner
    }

    try:
        advice = get_fix_advice(finding_data)

        return {
            "finding_id": finding.id,
            "title": finding.title,
            "ai_advice": advice
        }

    except RuntimeError as error:
        err_msg = str(error)
        print("AI ADVICE ERROR:", repr(error))
        status_code = 503 if ("503" in err_msg or "high demand" in err_msg.lower() or "unavailable" in err_msg.lower()) else 502
        raise HTTPException(
            status_code=status_code,
            detail=err_msg
        )


@router.get("/history")
def get_scan_history(
    current_user: User = Depends(get_current_user),
    db: Session = Depends(get_db)
):
    scans = db.query(Scan).filter(
        Scan.user_id == current_user.id
    ).order_by(
        Scan.created_at.desc()
    ).all()

    history = []

    for scan in scans:
        count = db.query(Finding).filter(
            Finding.scan_id == scan.id
        ).count()

        history.append({
            "scan_id": scan.id,
            "repository": scan.repo_url,
            "status": scan.status,
            "total_findings": count,
            "created_at": (
                scan.created_at.isoformat()
                if scan.created_at else None
            )
        })

    return {
        "total_scans": len(history),
        "scans": history
    }
