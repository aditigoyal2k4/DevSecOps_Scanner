
import shutil

from sqlalchemy.orm import Session

from backend.models.scan import Scan
from backend.models.finding import Finding

from backend.services.github_service import clone_repository

from backend.scanners.secrets import scan_secrets
from backend.scanners.python_scan import scan_python_code
from backend.scanners.docker_scan import scan_docker_config
from backend.scanners.dependency_scan import scan_dependencies
from backend.scanners.normalizer import normalize_findings


def execute_scan(scan_id: int, db: Session):
    scan = db.query(Scan).filter(Scan.id == scan_id).first()

    if not scan:
        raise ValueError("Scan record not found")

    if scan.status != "pending":
        raise ValueError("Scan is not pending")

    temp_dir = None

    try:
        # Mark scan as running
        scan.status = "running"
        db.commit()

        # Clone the GitHub repository
        temp_dir, repo_path = clone_repository(scan.repo_url)

        # Run all four security scans
        secrets = scan_secrets(repo_path)
        python_issues = scan_python_code(repo_path)
        docker_issues = scan_docker_config(repo_path)
        dependency_issues = scan_dependencies(repo_path)

        # Combine all scanner results
        findings = normalize_findings(
            gitleaks=secrets,
            bandit=python_issues,
            trivy_config=docker_issues,
            trivy_dependencies=dependency_issues
        )

        # Save findings in PostgreSQL
        db.add_all([
            Finding(
                scan_id=scan.id,
                title=item["title"],
                severity=item["severity"],
                description=item["description"],
                file_path=item["file_path"],
                line_number=item["line_number"],
                scanner=item["scanner"]
            )
            for item in findings
        ])

        # Mark scan as completed
        scan.status = "completed"
        db.commit()

        return {
            "scan_id": scan.id,
            "status": scan.status,
            "total_findings": len(findings)
        }

    except Exception:
        db.rollback()

        # Mark the scan as failed
        failed_scan = db.query(Scan).filter(
            Scan.id == scan_id
        ).first()

        if failed_scan:
            failed_scan.status = "failed"
            db.commit()

        raise

    finally:
        # Always remove temporary repository files
        if temp_dir:
            shutil.rmtree(temp_dir, ignore_errors=True)
