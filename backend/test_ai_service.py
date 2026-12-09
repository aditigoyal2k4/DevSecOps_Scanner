
from backend.services.ai_service import get_fix_advice

test_finding = {
    "title": "B602: subprocess call with shell=True",
    "severity": "HIGH",
    "description": "subprocess call with shell=True identified, security issue.",
    "file_path": "vulnerable.py",
    "line_number": 5,
    "scanner": "Bandit"
}

print("Requesting AI security advice...\n")

advice = get_fix_advice(test_finding)

print("AI FIX ADVISOR RESULT")
print("=" * 40)
print(advice)
