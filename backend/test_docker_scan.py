
from backend.scanners.docker_scan import scan_docker_config

repo_path = "tests/sample_vulnerable_repo"

findings = scan_docker_config(repo_path)

print("Total Docker issues detected:", len(findings))

for finding in findings:
    print("ID:", finding.get("ID"))
    print("Severity:", finding.get("Severity"))
    print("Title:", finding.get("Title"))
    print("File:", finding.get("Target"))
    print("-" * 40)
