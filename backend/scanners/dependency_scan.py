
import json
import subprocess
import tempfile
from pathlib import Path


def scan_dependencies(repo_path: str):
    repo_dir = Path(repo_path).resolve()

    if not repo_dir.is_dir():
        raise ValueError("Repository directory does not exist")

    try:
        with tempfile.TemporaryDirectory(prefix="trivy_") as temp_dir:
            report_path = Path(temp_dir) / "report.json"

            command = [
                "trivy",
                "fs",
                "--scanners", "vuln",
                "--format", "json",
                "--output", str(report_path),
                str(repo_dir)
            ]

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=300
            )

            if result.returncode != 0:
                raise RuntimeError("Trivy scan failed: " + result.stderr)

            report = json.loads(
                report_path.read_text(encoding="utf-8")
            )

            findings = []

            for target in report.get("Results") or []:
                for vulnerability in target.get("Vulnerabilities") or []:
                    findings.append({
                        **vulnerability,
                        "Target": target.get("Target"),
                        "Type": target.get("Type")
                    })

            return findings

    except subprocess.TimeoutExpired:
        raise RuntimeError("Dependency scan timed out")

    except FileNotFoundError:
        raise RuntimeError("Trivy is not installed or report is missing")

    except json.JSONDecodeError:
        raise RuntimeError("Unable to read Trivy JSON report")
