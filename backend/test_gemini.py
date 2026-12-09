
from backend.services.ai_service import get_fix_advice

test_finding = {
    "title": "Use of subprocess with shell=True",
    "severity": "HIGH",
    "description": "Calling subprocess with shell=True can allow command injection.",
    "file_path": "vulnerable.py",
    "line_number": 5,
    "scanner": "Bandit"
}

try:
    advice = get_fix_advice(test_finding)
    print("\nGemini AI Advice:\n")
    print(advice)
except RuntimeError as error:
    print("Test failed:", error)
