
import json
import subprocess
import tempfile
from pathlib import Path


def scan_docker_config(repo_path: str):
    repo_dir = Path(repo_path).resolve()

    if not repo_dir.is_dir():
        raise ValueError("Repository directory does not exist")

    try:
        with tempfile.TemporaryDirectory(prefix="trivy_") as temp_dir:
            report_path = Path(temp_dir) / "report.json"

            command = [
                "trivy",
                "config",
                "--format", "json",
                "--output", str(report_path),
                "--misconfig-scanners=dockerfile",
                str(repo_dir)
            ]

            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=180
            )

            if result.returncode != 0:
                raise RuntimeError("Trivy scan failed: " + result.stderr)

            report = json.loads(
                report_path.read_text(encoding="utf-8")
            )

            findings = []

            for target in report.get("Results") or []:
                for issue in target.get("Misconfigurations") or []:
                    findings.append({
                        **issue,
                        "Target": target.get("Target"),
                        "Type": target.get("Type")
                    })

            return findings

    except subprocess.TimeoutExpired:
        raise RuntimeError("Trivy scan timed out")

    except FileNotFoundError:
        raise RuntimeError("Trivy is not installed or report is missing")

    except json.JSONDecodeError:
        raise RuntimeError("Unable to read Trivy JSON report")
