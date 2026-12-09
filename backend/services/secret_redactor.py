
import re


PATTERNS = [
    # Passwords, API keys, tokens and secrets in assignments
    (
        re.compile(
            r"""(?i)\b(password|passwd|secret|token|api[_-]?key|access[_-]?key)\b(\s*[:=]\s*)(["']?)[^"'\s,;]+?\3"""
        ),
        r"\1\2[REDACTED]"
    ),

    # Bearer tokens
    (
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+"),
        "Bearer [REDACTED]"
    ),

    # GitHub tokens
    (
        re.compile(r"\b(gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b"),
        "[REDACTED_GITHUB_TOKEN]"
    ),

    # Google API keys
    (
        re.compile(r"\bAIza[0-9A-Za-z_-]{20,}\b"),
        "[REDACTED_GOOGLE_KEY]"
    ),

    # AWS access key IDs
    (
        re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
        "[REDACTED_AWS_KEY]"
    ),

    # Private key blocks
    (
        re.compile(
            r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
            re.DOTALL
        ),
        "[REDACTED_PRIVATE_KEY]"
    )
]


def redact_secrets(text: str) -> str:
    if not isinstance(text, str):
        return text

    for pattern, replacement in PATTERNS:
        text = pattern.sub(replacement, text)

    return text
