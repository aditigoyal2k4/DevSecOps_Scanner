
from fastapi import HTTPException
from backend.services.github_service import validate_github_url

test_urls = [
    "https://github.com/psf/requests",
    "https://example.com/test"
]

for url in test_urls:
    try:
        result = validate_github_url(url)
        print("VALID:", result)
    except HTTPException as error:
        print("INVALID:", url, "-", error.detail)
