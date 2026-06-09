"""
mitre_mapper.py
---------------
Maps detected alert technique IDs to MITRE ATT&CK descriptions and tactic categories.
Reference: https://attack.mitre.org/
"""

TECHNIQUE_MAP: dict[str, dict] = {
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": (
            "Adversaries may use brute force techniques to gain access to accounts "
            "when passwords are unknown or when password hashes are obtained."
        ),
        "url": "https://attack.mitre.org/techniques/T1110/",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Defense Evasion / Persistence / Privilege Escalation / Initial Access",
        "description": (
            "Adversaries may obtain and abuse credentials of existing accounts as a "
            "means of gaining initial access, persistence, privilege escalation, or "
            "defense evasion."
        ),
        "url": "https://attack.mitre.org/techniques/T1078/",
    },
    "T1021": {
        "name": "Remote Services",
        "tactic": "Lateral Movement",
        "description": (
            "Adversaries may use valid accounts to log into a service specifically "
            "designed to accept remote connections, such as SSH, and then perform "
            "actions as the logged-on user."
        ),
        "url": "https://attack.mitre.org/techniques/T1021/",
    },
    "T1041": {
        "name": "Exfiltration Over C2 Channel",
        "tactic": "Exfiltration",
        "description": (
            "Adversaries may steal data by exfiltrating it over an existing command "
            "and control channel."
        ),
        "url": "https://attack.mitre.org/techniques/T1041/",
    },
    "T1053": {
        "name": "Scheduled Task/Job",
        "tactic": "Execution / Persistence / Privilege Escalation",
        "description": (
            "Adversaries may abuse task scheduling functionality to facilitate initial "
            "or recurring execution of malicious code."
        ),
        "url": "https://attack.mitre.org/techniques/T1053/",
    },
    "T1070": {
        "name": "Indicator Removal on Host",
        "tactic": "Defense Evasion",
        "description": (
            "Adversaries may delete or alter generated artifacts on a host system, "
            "including logs or captured files such as quarantined malware."
        ),
        "url": "https://attack.mitre.org/techniques/T1070/",
    },
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": (
            "Adversaries may abuse command and script interpreters to execute commands, "
            "scripts, or binaries."
        ),
        "url": "https://attack.mitre.org/techniques/T1059/",
    },
}


def enrich_alert(alert: dict) -> dict:
    """Add MITRE ATT&CK details to an alert dict in-place. Returns the alert."""
    technique_id = alert.get("mitre_technique", "")
    technique = TECHNIQUE_MAP.get(technique_id, {})
    alert["mitre_name"] = technique.get("name", "Unknown")
    alert["mitre_tactic"] = technique.get("tactic", "Unknown")
    alert["mitre_description"] = technique.get("description", "")
    alert["mitre_url"] = technique.get("url", f"https://attack.mitre.org/techniques/{technique_id}/")
    return alert


def enrich_alerts(alerts: list[dict]) -> list[dict]:
    """Enrich a list of alerts with MITRE ATT&CK metadata."""
    return [enrich_alert(a) for a in alerts]


def get_technique(technique_id: str) -> dict:
    """Look up a technique by ID."""
    return TECHNIQUE_MAP.get(technique_id, {})
