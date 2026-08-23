import os
import re


def calculate_threat_score(file_name, extension, size):

    THREAT_RULES = {
        ".exe": (80, "Executable File"),
        ".bat": (35, "Batch Script"),
        ".ps1": (35, "PowerShell Script"),
        ".vbs": (30, "VBScript"),
        ".js": (20, "JavaScript File"),
    }

    SUSPICIOUS_KEYWORDS = [
        "virus",
        "trojan",
        "worm",
        "ransom",
        "payload",
        "backdoor",
        "keygen",
        "crack",
        "stealer",
        "miner",
        "rat",
        "inject",
    ] 

    FAKE_WINDOWS_FILES = [
        "svchost.exe",
        "explorer.exe",
        "services.exe",
        "lsass.exe",
        "winlogon.exe",
        "csrss.exe",
    ]

    score = 0
    reasons = []

    file_name = file_name.lower()
    extension = extension.lower()

    # =====================================================
    # Rule 1 — Suspicious filename keywords
    # =====================================================

    for keyword in SUSPICIOUS_KEYWORDS:

        if keyword in file_name:

            points = 20
            score += points

            reasons.append({
                "rule": "Suspicious Filename",
                "points": points
            })

            break

    # =====================================================
    # Rule 2 — Dangerous extension
    # =====================================================

    if extension in THREAT_RULES:

        points, reason = THREAT_RULES[extension]

        score += points

        reasons.append({
            "rule": reason,
            "points": points
        })

    # =====================================================
    # Rule 3 — Double extension
    # Example: invoice.pdf.exe
    # =====================================================

    name_without_extension = os.path.splitext(file_name)[0]

    if "." in name_without_extension:

        points = 15

        score += points

        reasons.append({
            "rule": "Double Extension Detected",
            "points": points
        })

    # =====================================================
    # Rule 4 — Hidden file
    # =====================================================

    if file_name.startswith("."):

        points = 10

        score += points

        reasons.append({
            "rule": "Hidden File",
            "points": points
        })

    # =====================================================
    # Rule 5 — Empty file
    # =====================================================

    if size == 0:

        points = 5

        score += points

        reasons.append({
            "rule": "Empty File",
            "points": points
        })

    # =====================================================
    # Rule 6 — Large executable
    # =====================================================

    if extension == ".exe" and size > 100 * 1024 * 1024:

        points = 10

        score += points

        reasons.append({
            "rule": "Large Executable",
            "points": points
        })

    # =====================================================
    # Rule 7 — Fake Windows system filename
    # =====================================================

    if file_name in FAKE_WINDOWS_FILES:

        points = 20

        score += points

        reasons.append({
            "rule": "Fake Windows System File",
            "points": points
        })

    # =====================================================
    # Rule 8 — Random executable filename
    # Example: a83jd82k.exe
    # =====================================================

    random_pattern = r"^[a-z0-9]{8,}\.exe$"

    if re.match(random_pattern, file_name):

        points = 15

        score += points

        reasons.append({
            "rule": "Random Filename",
            "points": points
        })

    # =====================================================
    # Final score
    # =====================================================

    score = min(score, 100)

    # =====================================================
    # Risk level
    # =====================================================

    if score >= 70:

        risk_level = "HIGH"

    elif score >= 30:

        risk_level = "MEDIUM"

    else:

        risk_level = "LOW"

    # =====================================================
    # Recommended action
    # =====================================================

    if risk_level == "HIGH":

        action = "QUARANTINE"

    elif risk_level == "MEDIUM":

        action = "MONITOR"

    else:

        action = "ALLOW"

    return score, reasons, risk_level, action 
def calculate_intelligence_score(intelligence):
    """
    Evaluate normalized threat intelligence.

    Returns:
        score, reasons, risk_level, action
    """

    score = intelligence.risk_score or 0
    reasons = []

    # Rule 1 — Intelligence supplied risk score
    if score > 0:
        reasons.append({
            "rule": "Source Risk Score",
            "points": score
        })

    # Rule 2 — Suspicious indicators
    suspicious_indicators = [
        "powershell",
        "encoded_command",
        "payload",
        "backdoor",
        "ransomware",
        "trojan",
        "stealer",
        "keylogger",
        "malware",
        "botnet",
        "c2",
        "command_and_control",
    ]

    for indicator in intelligence.indicators:
        indicator_lower = indicator.lower()

        for keyword in suspicious_indicators:
            if keyword in indicator_lower:
                points = 10
                score += points

                reasons.append({
                    "rule": "Suspicious Intelligence Indicator",
                    "indicator": indicator,
                    "points": points
                })

                break

    # Rule 3 — High-risk categories
    high_risk_categories = [
        "malware",
        "ransomware",
        "phishing",
        "command_and_control",
        "execution",
        "credential_access",
    ]

    if intelligence.category:
        if intelligence.category.lower() in high_risk_categories:
            points = 10
            score += points

            reasons.append({
                "rule": "High-Risk Intelligence Category",
                "category": intelligence.category,
                "points": points
            })

    # Never allow score above 100
    score = min(score, 100)

    # Risk classification
    if score >= 70:
        risk_level = "HIGH"
        action = "ALERT"
    elif score >= 30:
        risk_level = "MEDIUM"
        action = "MONITOR"
    else:
        risk_level = "LOW"
        action = "ALLOW"

    return score, reasons, risk_level, action  
