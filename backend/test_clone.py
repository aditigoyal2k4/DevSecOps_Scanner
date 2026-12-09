
import shutil
from backend.services.github_service import clone_repository

repo_url = "https://github.com/psf/requests"

temp_dir = None

try:
    temp_dir, repo_path = clone_repository(repo_url)

    print("Repository cloned successfully!")
    print("Repository location:", repo_path)

except Exception as error:
    print("Clone failed:", error)

finally:
    if temp_dir:
        shutil.rmtree(temp_dir, ignore_errors=True)
        print("Temporary files cleaned up!")
