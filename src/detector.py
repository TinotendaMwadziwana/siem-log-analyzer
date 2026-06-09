"""
detector.py
-----------
Rule-based threat detection engine. Consumes normalized events from parser.py
and applies detection rules defined in config.yaml, returning a list of alerts.
"""

import logging
from collections import defaultdict
from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network

import yaml

logger = logging.getLogger(__name__)

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def load_config(config_path: str = "config.yaml") -> dict:
    with open(config_path, "r") as f:
        return yaml.safe_load(f)


def make_alert(rule_name: str, mitre: str, severity: str,
               description: str, events: list[dict]) -> dict:
    return {
        "rule": rule_name,
        "mitre_technique": mitre,
        "severity": severity,
        "description": description,
        "event_count": len(events),
        "first_seen": min((e["timestamp"] for e in events if e["timestamp"]), default=None),
        "last_seen": max((e["timestamp"] for e in events if e["timestamp"]), default=None),
        "source_ips": list({e["source_ip"] for e in events if e["source_ip"]}),
        "users": list({e["user"] for e in events if e["user"]}),
        "hostnames": list({e["hostname"] for e in events if e["hostname"]}),
        "sample_events": [e["raw"] for e in events[:3]],
    }


def _is_internal(ip_str: str, subnets: list[str]) -> bool:
    try:
        ip = ip_address(ip_str)
        return any(ip in ip_network(s, strict=False) for s in subnets)
    except ValueError:
        return False


# ─────────────────────────────────────────────
# Detection Rules
# ─────────────────────────────────────────────

def detect_brute_force(events: list[dict], cfg: dict) -> list[dict]:
    """T1110 — multiple failed logins from the same IP within a time window."""
    alerts = []
    if not cfg.get("enabled"):
        return alerts

    threshold = cfg.get("threshold", 5)
    window = timedelta(seconds=cfg.get("window_seconds", 60))

    failed_keywords = ["failed", "invalid", "authentication failure",
                       "wrong password", "logon failure", "4625"]

    # Group failed login events by source IP
    ip_events: dict[str, list] = defaultdict(list)
    for e in events:
        msg = (e.get("message") or "").lower()
        if any(kw in msg for kw in failed_keywords) and e.get("source_ip"):
            ip_events[e["source_ip"]].append(e)

    for ip, evts in ip_events.items():
        evts_sorted = sorted(
            [e for e in evts if e.get("timestamp")],
            key=lambda x: x["timestamp"]
        )
        # Sliding window
        for i, start_evt in enumerate(evts_sorted):
            window_evts = [
                e for e in evts_sorted[i:]
                if e["timestamp"] - start_evt["timestamp"] <= window
            ]
            if len(window_evts) >= threshold:
                alerts.append(make_alert(
                    "Brute Force Login", cfg["mitre"], cfg["severity"],
                    f"{len(window_evts)} failed login attempts from {ip} "
                    f"within {cfg['window_seconds']}s",
                    window_evts
                ))
                break  # one alert per IP

    return alerts


def detect_privilege_escalation(events: list[dict], cfg: dict) -> list[dict]:
    """T1078 — privileged command usage, especially outside business hours."""
    alerts = []
    if not cfg.get("enabled"):
        return alerts

    commands = cfg.get("commands", ["sudo", "su -", "su root"])
    alert_outside = cfg.get("alert_outside_hours", True)

    try:
        bh_start = datetime.strptime(cfg.get("business_hours_start", "08:00"), "%H:%M").time()
        bh_end = datetime.strptime(cfg.get("business_hours_end", "18:00"), "%H:%M").time()
    except ValueError:
        bh_start, bh_end = None, None

    matched = []
    for e in events:
        msg = (e.get("message") or "").lower()
        if any(cmd.lower() in msg for cmd in commands):
            outside = False
            if alert_outside and bh_start and e.get("timestamp"):
                t = e["timestamp"].time()
                outside = not (bh_start <= t <= bh_end)
            if outside or not alert_outside:
                matched.append(e)

    if matched:
        alerts.append(make_alert(
            "Privilege Escalation", cfg["mitre"], cfg["severity"],
            f"{len(matched)} privileged command event(s) detected "
            f"(outside business hours: {cfg.get('business_hours_start')}–{cfg.get('business_hours_end')})",
            matched
        ))
    return alerts


def detect_lateral_movement(events: list[dict], cfg: dict) -> list[dict]:
    """T1021 — SSH connections from one source to multiple internal hosts."""
    alerts = []
    if not cfg.get("enabled"):
        return alerts

    min_hosts = cfg.get("min_unique_hosts", 3)
    window = timedelta(minutes=cfg.get("window_minutes", 30))
    subnets = cfg.get("internal_subnets", ["10.0.0.0/8", "192.168.0.0/16"])

    ssh_keywords = ["sshd", "ssh ", "accepted publickey", "accepted password", "new session"]

    ssh_events: dict[str, list] = defaultdict(list)
    for e in events:
        msg = (e.get("message") or "").lower()
        if any(kw in msg for kw in ssh_keywords) and e.get("source_ip"):
            if _is_internal(e["source_ip"], subnets):
                ssh_events[e["source_ip"]].append(e)

    for ip, evts in ssh_events.items():
        evts_sorted = sorted(
            [e for e in evts if e.get("timestamp")],
            key=lambda x: x["timestamp"]
        )
        for i, start_evt in enumerate(evts_sorted):
            window_evts = [
                e for e in evts_sorted[i:]
                if e["timestamp"] - start_evt["timestamp"] <= window
            ]
            unique_hosts = {e.get("hostname") for e in window_evts if e.get("hostname")}
            if len(unique_hosts) >= min_hosts:
                alerts.append(make_alert(
                    "Lateral Movement via SSH", cfg["mitre"], cfg["severity"],
                    f"Source {ip} connected to {len(unique_hosts)} internal hosts "
                    f"({', '.join(list(unique_hosts)[:5])}) within {cfg['window_minutes']} minutes",
                    window_evts
                ))
                break

    return alerts


def detect_persistence(events: list[dict], cfg: dict) -> list[dict]:
    """T1053 — scheduled task or cron job creation."""
    alerts = []
    if not cfg.get("enabled"):
        return alerts

    patterns = cfg.get("patterns", ["crontab", "cron.d", "at ", "systemctl enable"])
    matched = [
        e for e in events
        if any(p.lower() in (e.get("message") or "").lower() for p in patterns)
    ]
    if matched:
        alerts.append(make_alert(
            "Persistence Mechanism Detected", cfg["mitre"], cfg["severity"],
            f"{len(matched)} event(s) suggest scheduled task or persistence creation",
            matched
        ))
    return alerts


def detect_defense_evasion(events: list[dict], cfg: dict) -> list[dict]:
    """T1070 — log clearing or audit tampering."""
    alerts = []
    if not cfg.get("enabled"):
        return alerts

    patterns = cfg.get("patterns", ["rm -rf /var/log", "auditctl -e 0"])
    matched = [
        e for e in events
        if any(p.lower() in (e.get("message") or "").lower() for p in patterns)
    ]
    if matched:
        alerts.append(make_alert(
            "Defense Evasion / Log Tampering", cfg["mitre"], cfg["severity"],
            f"{len(matched)} event(s) indicate potential log clearing or audit disabling",
            matched
        ))
    return alerts


def detect_suspicious_process(events: list[dict], cfg: dict) -> list[dict]:
    """T1059 — shell spawned from unexpected parent process (web shell indicator)."""
    alerts = []
    if not cfg.get("enabled"):
        return alerts

    parents = cfg.get("suspicious_parents", ["apache2", "nginx", "php"])
    shells = cfg.get("child_shells", ["/bin/sh", "/bin/bash", "cmd.exe"])

    matched = []
    for e in events:
        msg = (e.get("message") or "").lower()
        proc = (e.get("process") or "").lower()
        if (any(p.lower() in proc or p.lower() in msg for p in parents) and
                any(s.lower() in msg for s in shells)):
            matched.append(e)

    if matched:
        alerts.append(make_alert(
            "Suspicious Process / Possible Web Shell", cfg["mitre"], cfg["severity"],
            f"{len(matched)} event(s) show shell spawned from a web/app server process",
            matched
        ))
    return alerts


# ─────────────────────────────────────────────
# Orchestrator
# ─────────────────────────────────────────────

RULE_FUNCS = {
    "brute_force": detect_brute_force,
    "privilege_escalation": detect_privilege_escalation,
    "lateral_movement": detect_lateral_movement,
    "persistence": detect_persistence,
    "defense_evasion": detect_defense_evasion,
    "suspicious_process": detect_suspicious_process,
}


def run_detections(events: list[dict], config_path: str = "config.yaml") -> list[dict]:
    """
    Run all enabled detection rules against parsed events.

    Returns:
        Sorted list of alert dicts (CRITICAL first).
    """
    config = load_config(config_path)
    rules_cfg = config.get("rules", {})

    all_alerts = []
    for rule_name, func in RULE_FUNCS.items():
        rule_cfg = rules_cfg.get(rule_name, {})
        try:
            alerts = func(events, rule_cfg)
            all_alerts.extend(alerts)
            if alerts:
                logger.info(f"Rule '{rule_name}' fired {len(alerts)} alert(s)")
        except Exception as e:
            logger.error(f"Error running rule '{rule_name}': {e}", exc_info=True)

    # Sort by severity descending
    all_alerts.sort(key=lambda a: SEVERITY_ORDER.get(a["severity"], 0), reverse=True)
    return all_alerts
