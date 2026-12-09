
from pathlib import Path
from unittest.mock import patch

from backend.database import SessionLocal
from backend.models.user import User
from backend.models.scan import Scan
from backend.models.finding import Finding
from backend.services.scan_service import execute_scan


db = SessionLocal()

try:
    # Get an existing user
    user = db.query(User).first()

    if not user:
        raise RuntimeError("Register a user before testing")

    # Create a pending scan record
    scan = Scan(
        user_id=user.id,
        repo_url="https://github.com/example/sample",
        status="pending"
    )

    db.add(scan)
    db.commit()
    db.refresh(scan)

    # Use our local vulnerable repository instead of cloning
    sample_path = str(
        Path("tests/sample_vulnerable_repo").resolve()
    )

    with patch(
        "backend.services.scan_service.clone_repository",
        return_value=(None, sample_path)
    ):
        result = execute_scan(scan.id, db)

    print("Scan result:", result)

    # Verify findings were saved in PostgreSQL
    saved_count = db.query(Finding).filter(
        Finding.scan_id == scan.id
    ).count()

    print("Findings saved in PostgreSQL:", saved_count)

finally:
    db.close()
