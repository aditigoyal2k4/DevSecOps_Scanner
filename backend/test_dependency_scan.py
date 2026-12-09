
from backend.scanners.dependency_scan import scan_dependencies

repo_path = "tests/sample_vulnerable_repo"

findings = scan_dependencies(repo_path)

print("Total dependency vulnerabilities:", len(findings))

for finding in findings:
    print("Package:", finding.get("PkgName"))
    print("Vulnerability:", finding.get("VulnerabilityID"))
    print("Severity:", finding.get("Severity"))
    print("Installed:", finding.get("InstalledVersion"))
    print("Fixed Version:", finding.get("FixedVersion"))
    print("-" * 40)
