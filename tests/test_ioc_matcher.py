"""
test_ioc_matcher.py
-------------------
Unit tests for the IOC matcher.
"""

import os
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from ioc_matcher import IOCMatcher

SAMPLE_IOC_CSV = """\
type,value,description,source,severity
ip,192.0.2.1,Known C2 server,ThreatFox,CRITICAL
ip,198.51.100.99,Phishing origin,OSINT,HIGH
domain,evil.example.com,Malware domain,AlienVault,HIGH
hash,d41d8cd98f00b204e9800998ecf8427e,Empty file hash test,VirusTotal,LOW
"""


def make_event(msg, ip=None):
    return {
        "timestamp": None,
        "source_ip": ip,
        "hostname": "test-host",
        "user": "testuser",
        "message": msg,
        "raw": msg,
        "log_type": "test",
        "event_id": None,
        "process": None,
    }


class TestIOCMatcher(unittest.TestCase):
    def setUp(self):
        self.f = tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False)
        self.f.write(SAMPLE_IOC_CSV)
        self.f.close()
        self.matcher = IOCMatcher(self.f.name)

    def tearDown(self):
        os.unlink(self.f.name)

    def test_loads_iocs(self):
        self.assertEqual(len(self.matcher.iocs), 4)

    def test_matches_ip_in_message(self):
        events = [make_event("Connection from 192.0.2.1 port 4444")]
        matches = self.matcher.match_all(events)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["matched_value"], "192.0.2.1")

    def test_matches_domain_in_message(self):
        events = [make_event("DNS query for evil.example.com resolved")]
        matches = self.matcher.match_all(events)
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0]["ioc"]["type"], "domain")

    def test_no_match_clean_event(self):
        events = [make_event("Normal user login from 10.0.0.5")]
        matches = self.matcher.match_all(events)
        self.assertEqual(len(matches), 0)

    def test_deduplicates_matches(self):
        events = [make_event("192.0.2.1 repeated 192.0.2.1")]
        matches = self.matcher.match_all(events)
        self.assertEqual(len(matches), 1)

    def test_missing_ioc_file(self):
        matcher = IOCMatcher("/nonexistent/ioc.csv")
        matches = matcher.match_all([make_event("192.0.2.1")])
        self.assertEqual(matches, [])

    def test_multiple_iocs_in_one_event(self):
        events = [make_event("traffic to 192.0.2.1 and 198.51.100.99 detected")]
        matches = self.matcher.match_all(events)
        self.assertEqual(len(matches), 2)


if __name__ == "__main__":
    unittest.main()
