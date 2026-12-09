
from backend.services.secret_redactor import redact_secrets


sample_text = """
password = "mySecret123"
api_key = "ABC123XYZ456"
Authorization: Bearer abc.def.ghi
github_token = "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
google_key = "AIza123456789012345678901234"
aws_key = "AKIAIOSFODNN7EXAMPLE"
"""

result = redact_secrets(sample_text)

print("Original text:")
print(sample_text)

print("\nRedacted text:")
print(result)

assert "mySecret123" not in result
assert "ABC123XYZ456" not in result
assert "abc.def.ghi" not in result
assert "ghp_ABCDEFGHIJKLMNOPQRSTUVWXYZ123456" not in result
assert "AIza123456789012345678901234" not in result
assert "AKIAIOSFODNN7EXAMPLE" not in result

print("\nAll redaction tests passed!")
