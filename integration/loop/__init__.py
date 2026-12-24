"""The bonus: Software Security (Red), Fundamentals of Cybersecurity (Blue) and GRC working as one platform.

The three projects stay separate folders. This package only imports them and passes data between them.
"""
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RED, BLUE, GRC = (ROOT.parent / name for name in
                  ("software-security", "fundamentals-of-cybersecurity", "it-security-risk-management"))
for folder in (RED, BLUE, GRC):
    if str(folder) not in sys.path:
        sys.path.append(str(folder))
