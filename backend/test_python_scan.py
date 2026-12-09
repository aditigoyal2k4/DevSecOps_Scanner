
from backend.scanners.python_scan import scan_python_code

repo_path = "tests/sample_vulnerable_repo"

findings = scan_python_code(repo_path)

print("Total vulnerabilities detected:", len(findings))

for finding in findings:
    print("Issue:", finding.get("test_id"))
    print("Severity:", finding.get("issue_severity"))
    print("Confidence:", finding.get("issue_confidence"))
    print("Description:", finding.get("issue_text"))
    print("File:", finding.get("filename"))
    print("Line:", finding.get("line_number"))
