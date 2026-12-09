
from pathlib import Path
from backend.scanners.secrets import scan_secrets

repo_path = "tests/sample_vulnerable_repo"
config_path = Path("tests/test-gitleaks.toml").resolve()

findings = scan_secrets(repo_path, config_path=config_path)

print("Total secrets detected:", len(findings))

for finding in findings:
    print("Rule:", finding.get("RuleID"))
    print("File:", finding.get("File"))
    print("Line:", finding.get("StartLine"))
    print("Secret:", finding.get("Secret"))
