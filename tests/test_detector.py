"""
test_detector.py
----------------
Unit tests for the threat detection engine.
"""

import sys
import unittest
from datetime import datetime, timedelta
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from detector import (
    detect_brute_force, detect_privilege_escalation,
    detect_lateral_movement, detect_defense_evasion,
    detect_persistence, detect_suspicious_process,
)

BASE_TS = datetime(2025, 6, 9, 13, 0, 0)

BF_CFG = {"enabled": True, "threshold": 3, "window_seconds": 60,
          "severity": "CRITICAL", "mitre": "T1110"}
PE_CFG = {"enabled": True, "commands": ["sudo", "su -"],
          "business_hours_start": "08:00", "business_hours_end": "18:00",
          "alert_outside_hours": True, "severity": "HIGH", "mitre": "T1078"}
LM_CFG = {"enabled": True, "min_unique_hosts": 3, "window_minutes": 30,
          "internal_subnets": ["10.0.0.0/8", "192.168.0.0/16"],
          "severity": "HIGH", "mitre": "T1021"}
DE_CFG = {"enabled": True, "patterns": ["rm -rf /var/log", "auditctl -e 0"],
          "severity": "CRITICAL", "mitre": "T1070"}
PE2_CFG = {"enabled": True, "patterns": ["crontab -e", "cron.d"],
           "severity": "MEDIUM", "mitre": "T1053"}
SP_CFG = {"enabled": True,
          "suspicious_parents": ["apache2", "nginx"],
          "child_shells": ["/bin/sh", "/bin/bash"],
          "severity": "HIGH", "mitre": "T1059"}


def make_event(msg, ip="192.168.1.1", host="server-01", user="root",
               ts=None, proc="sshd"):
    return {
        "timestamp": ts or BASE_TS,
        "source_ip": ip,
        "hostname": host,
        "user": user,
        "process": proc,
        "message": msg,
        "raw": msg,
        "log_type": "syslog",
        "event_id": None,
    }


class TestBruteForce(unittest.TestCase):
    def _make_failed_logins(self, count, ip="1.2.3.4", spread_seconds=5):
        return [
            make_event(f"Failed password for root from {ip} port 22",
                       ip=ip, ts=BASE_TS + timedelta(seconds=i * spread_seconds))
            for i in range(count)
        ]

    def test_triggers_above_threshold(self):
        events = self._make_failed_logins(5)
        alerts = detect_brute_force(events, BF_CFG)
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "Brute Force Login")

    def test_no_alert_below_threshold(self):
        events = self._make_failed_logins(2)
        alerts = detect_brute_force(events, BF_CFG)
        self.assertEqual(len(alerts), 0)

    def test_multiple_ips_independent(self):
        events = self._make_failed_logins(4, ip="1.2.3.4")
        events += self._make_failed_logins(4, ip="5.6.7.8")
        alerts = detect_brute_force(events, BF_CFG)
        source_ips = {a["source_ips"][0] for a in alerts if a["source_ips"]}
        self.assertIn("1.2.3.4", source_ips)
        self.assertIn("5.6.7.8", source_ips)

    def test_disabled_rule(self):
        events = self._make_failed_logins(10)
        alerts = detect_brute_force(events, {**BF_CFG, "enabled": False})
        self.assertEqual(len(alerts), 0)

    def test_out_of_window_no_alert(self):
        # 2 events 90s apart — only 2 in any window, below threshold of 3
        events = self._make_failed_logins(2, spread_seconds=90)
        alerts = detect_brute_force(events, BF_CFG)
        self.assertEqual(len(alerts), 0)


class TestPrivilegeEscalation(unittest.TestCase):
    def test_triggers_outside_hours(self):
        ts = datetime(2025, 6, 9, 2, 0, 0)  # 2 AM
        events = [make_event("sudo su - root", ts=ts)]
        alerts = detect_privilege_escalation(events, PE_CFG)
        self.assertEqual(len(alerts), 1)

    def test_no_alert_during_hours(self):
        ts = datetime(2025, 6, 9, 10, 0, 0)  # 10 AM
        events = [make_event("sudo apt-get update", ts=ts)]
        alerts = detect_privilege_escalation(events, PE_CFG)
        self.assertEqual(len(alerts), 0)


class TestLateralMovement(unittest.TestCase):
    def test_triggers_multiple_hosts(self):
        events = [
            make_event("Accepted password for admin sshd", ip="10.0.0.45", host=f"server-0{i}")
            for i in range(4)
        ]
        alerts = detect_lateral_movement(events, LM_CFG)
        self.assertEqual(len(alerts), 1)

    def test_no_alert_few_hosts(self):
        events = [
            make_event("Accepted password for admin sshd", ip="10.0.0.45", host="server-01"),
            make_event("Accepted password for admin sshd", ip="10.0.0.45", host="server-02"),
        ]
        alerts = detect_lateral_movement(events, LM_CFG)
        self.assertEqual(len(alerts), 0)


class TestDefenseEvasion(unittest.TestCase):
    def test_triggers_on_log_clear(self):
        events = [make_event("rm -rf /var/log/auth.log")]
        alerts = detect_defense_evasion(events, DE_CFG)
        self.assertEqual(len(alerts), 1)

    def test_no_false_positive(self):
        events = [make_event("ls /var/log/syslog")]
        alerts = detect_defense_evasion(events, DE_CFG)
        self.assertEqual(len(alerts), 0)


class TestPersistence(unittest.TestCase):
    def test_triggers_crontab(self):
        events = [make_event("user edited crontab -e for root")]
        alerts = detect_persistence(events, PE2_CFG)
        self.assertEqual(len(alerts), 1)


class TestSuspiciousProcess(unittest.TestCase):
    def test_triggers_webshell_indicator(self):
        events = [make_event("apache2 spawned /bin/bash process", proc="apache2")]
        alerts = detect_suspicious_process(events, SP_CFG)
        self.assertEqual(len(alerts), 1)

    def test_no_alert_normal_process(self):
        events = [make_event("cron spawned backup.sh", proc="cron")]
        alerts = detect_suspicious_process(events, SP_CFG)
        self.assertEqual(len(alerts), 0)


if __name__ == "__main__":
    unittest.main()
