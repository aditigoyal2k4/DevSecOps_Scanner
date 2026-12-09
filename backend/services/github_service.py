
import re
import tempfile
import shutil
from pathlib import Path

from fastapi import HTTPException
from git import Repo, GitCommandError


def validate_github_url(repo_url: str):
    pattern = r"^https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/?$"

    if not re.fullmatch(pattern, repo_url):
        raise HTTPException(
            status_code=400,
            detail="Invalid GitHub repository URL"
        )

    return repo_url.rstrip("/")


def clone_repository(repo_url: str):
    repo_url = validate_github_url(repo_url)

    temp_dir = tempfile.mkdtemp(prefix="devsecops_")
    repo_path = Path(temp_dir) / "repository"

    try:
        Repo.clone_from(
            repo_url,
            repo_path,
            depth=1,
            no_checkout=False,
            multi_options=["--no-recurse-submodules"],
            kill_after_timeout=60
        )

        return temp_dir, str(repo_path)

    except (GitCommandError, Exception):
        shutil.rmtree(temp_dir, ignore_errors=True)

        raise HTTPException(
            status_code=400,
            detail="Unable to clone repository"
        )
