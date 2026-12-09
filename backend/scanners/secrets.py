
import subprocess
import json


def scan_secrets(repo_path: str, config_path: str = None):
    try:
        command = [
            "gitleaks",
            "dir",
            ".",
            "--report-format", "json",
            "--report-path", "-",
            "--redact", "100"
        ]

        # Use custom configuration only when explicitly provided.
        if config_path:
            command.extend(["--config", config_path])

        result = subprocess.run(
            command,
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=120
        )

        if result.returncode not in (0, 1):
            raise RuntimeError("Gitleaks scan failed: " + result.stderr)

        findings = (
            json.loads(result.stdout)
            if result.stdout.strip()
            else []
        )

        return findings

    except subprocess.TimeoutExpired:
        raise RuntimeError("Gitleaks scan timed out")

    except json.JSONDecodeError:
        raise RuntimeError("Unable to read Gitleaks report")

    except FileNotFoundError:
        raise RuntimeError("Gitleaks is not installed or not in PATH")
