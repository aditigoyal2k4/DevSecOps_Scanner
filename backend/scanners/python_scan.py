
import subprocess
import json
import sys
import shutil


def scan_python_code(repo_path: str):
    try:
        bandit_cmd = [sys.executable, "-m", "bandit"] if shutil.which("bandit") is None else ["bandit"]
        result = subprocess.run(
            bandit_cmd + [
                "-r",
                ".",
                "-x",
                "tests,*/tests/*,test,*/test/*",
                "-f", "json",
                "--exit-zero",
                "-q"
            ],
            cwd=repo_path,
            capture_output=True,
            text=True,
            timeout=120
        )

        if result.returncode != 0:
            raise RuntimeError("Bandit scan failed: " + result.stderr)

        report = json.loads(result.stdout)

        return report.get("results", [])

    except subprocess.TimeoutExpired:
        raise RuntimeError("Bandit scan timed out")

    except json.JSONDecodeError:
        raise RuntimeError("Unable to read Bandit report")

    except FileNotFoundError:
        raise RuntimeError("Bandit is not installed or not in PATH")
