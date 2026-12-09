def normalize_findings(
    gitleaks=None,
    bandit=None,
    trivy_config=None,
    trivy_dependencies=None
):
    findings = []

    # Gitleaks findings
    for item in gitleaks or []:
        findings.append({
            "title": f"Secret detected: {item.get('RuleID', 'Unknown')}",
            "severity": "HIGH",
            "description": item.get("Description", "Potential secret exposure"),
            "file_path": item.get("File"),
            "line_number": item.get("StartLine"),
            "scanner": "Gitleaks"
        })

    # Bandit findings
    for item in bandit or []:
        findings.append({
            "title": f"{item.get('test_id', 'Unknown')}: {item.get('issue_text', 'Security issue')}",
            "severity": item.get("issue_severity", "MEDIUM").upper(),
            "description": item.get("issue_text", ""),
            "file_path": item.get("filename"),
            "line_number": item.get("line_number"),
            "scanner": "Bandit"
        })

    # Trivy Dockerfile findings
    
    # Trivy Dockerfile findings
    for item in trivy_config or []:
        cause = item.get("CauseMetadata") or {}

        line_number = cause.get("StartLine")

        findings.append({
            "title": f"{item.get('ID', 'Unknown')}: {item.get('Title', 'Docker issue')}",
            "severity": item.get("Severity", "MEDIUM").upper(),
            "description": item.get("Message") or item.get("Description", ""),
            "file_path": item.get("Target"),
            "line_number": line_number,
            "scanner": "Trivy"
        })


    # Trivy dependency findings
    for item in trivy_dependencies or []:
        package = item.get("PkgName", "Unknown package")
        version = item.get("InstalledVersion", "Unknown")
        fixed = item.get("FixedVersion", "No fixed version listed")
        cve = item.get("VulnerabilityID", "Unknown")

        findings.append({
            "title": f"{cve}: {package}",
            "severity": item.get("Severity", "MEDIUM").upper(),
            "description": (
                f"Installed version: {version}. "
                f"Fixed version: {fixed}. "
                f"{item.get('Description') or ''}"
            ),
            "file_path": item.get("Target"),
            "line_number": None,
            "scanner": "Trivy"
        })

    return findings
