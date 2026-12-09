
from pathlib import Path

from backend.scanners.secrets import scan_secrets
from backend.scanners.python_scan import scan_python_code
from backend.scanners.docker_scan import scan_docker_config
from backend.scanners.dependency_scan import scan_dependencies
from backend.scanners.normalizer import normalize_findings


repo_path = "tests/sample_vulnerable_repo"
config_path = Path("tests/test-gitleaks.toml").resolve()

# Run all four scanners
secrets = scan_secrets(repo_path, config_path=config_path)
python_issues = scan_python_code(repo_path)
docker_issues = scan_docker_config(repo_path)
dependency_issues = scan_dependencies(repo_path)

# Convert all results into one common format
findings = normalize_findings(
    gitleaks=secrets,
    bandit=python_issues,
    trivy_config=docker_issues,
    trivy_dependencies=dependency_issues
)

print("Total normalized findings:", len(findings))

for finding in findings:
    print("\nScanner:", finding["scanner"])
    print("Title:", finding["title"])
    print("Severity:", finding["severity"])
    print("File:", finding["file_path"])
    print("Line:", finding["line_number"])
