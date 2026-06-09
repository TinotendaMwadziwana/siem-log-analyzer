"""
test_parser.py
--------------
Unit tests for log parsers.
"""

import os
import sys
import json
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent / "src"))
from parser import parse_syslog, parse_apache, parse_windows_events, parse_csv, parse


SAMPLE_SYSLOG = """\
Jun  9 13:14:22 webserver-01 sshd[1234]: Failed password for root from 192.168.1.105 port 22 ssh2
Jun  9 13:14:23 webserver-01 sshd[1234]: Failed password for root from 192.168.1.105 port 22 ssh2
Jun  9 13:15:00 webserver-01 sudo: user john : command not allowed ; TTY=pts/0 ; PWD=/home/john
Jun  9 13:16:10 db-server-01 sshd[5678]: Accepted password for admin from 10.0.0.45 port 22 ssh2
"""

SAMPLE_APACHE = """\
192.168.2.10 - frank [09/Jun/2025:13:55:36 +0000] "GET /index.html HTTP/1.1" 200 2326 "-" "Mozilla/5.0"
10.0.0.99 - - [09/Jun/2025:13:55:37 +0000] "POST /admin/login HTTP/1.1" 401 512 "-" "curl/7.68.0"
"""

SAMPLE_WINDOWS = json.dumps([
    {
        "EventID": 4625,
        "TimeCreated": "2025-06-09T13:14:22Z",
        "Computer": "WIN-SERVER01",
        "SubjectUserName": "admin",
        "IpAddress": "192.168.1.105",
        "Message": "An account failed to log on. Failure reason: Unknown user name or bad password.",
    },
    {
        "EventID": 4688,
        "TimeCreated": "2025-06-09T14:00:00Z",
        "Computer": "WIN-SERVER02",
        "SubjectUserName": "svc_account",
        "Message": "A new process has been created. Process: cmd.exe",
    },
])

SAMPLE_CSV = "timestamp,source_ip,user,hostname,message\n2025-06-09 13:14:22,192.168.1.105,root,webserver-01,Failed password attempt\n"


class TestSyslogParser(unittest.TestCase):
    def setUp(self):
        self.f = tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False)
        self.f.write(SAMPLE_SYSLOG)
        self.f.close()

    def tearDown(self):
        os.unlink(self.f.name)

    def test_parses_events(self):
        events = parse_syslog(self.f.name)
        self.assertEqual(len(events), 4)

    def test_extracts_ip(self):
        events = parse_syslog(self.f.name)
        self.assertEqual(events[0]["source_ip"], "192.168.1.105")

    def test_extracts_hostname(self):
        events = parse_syslog(self.f.name)
        self.assertEqual(events[0]["hostname"], "webserver-01")

    def test_log_type(self):
        events = parse_syslog(self.f.name)
        self.assertTrue(all(e["log_type"] == "syslog" for e in events))


class TestApacheParser(unittest.TestCase):
    def setUp(self):
        self.f = tempfile.NamedTemporaryFile(mode="w", suffix=".log", delete=False)
        self.f.write(SAMPLE_APACHE)
        self.f.close()

    def tearDown(self):
        os.unlink(self.f.name)

    def test_parses_events(self):
        events = parse_apache(self.f.name)
        self.assertEqual(len(events), 2)

    def test_extracts_ip(self):
        events = parse_apache(self.f.name)
        self.assertEqual(events[0]["source_ip"], "192.168.2.10")

    def test_log_type(self):
        events = parse_apache(self.f.name)
        self.assertTrue(all(e["log_type"] == "apache" for e in events))


class TestWindowsParser(unittest.TestCase):
    def setUp(self):
        self.f = tempfile.NamedTemporaryFile(mode="w", suffix=".json", delete=False)
        self.f.write(SAMPLE_WINDOWS)
        self.f.close()

    def tearDown(self):
        os.unlink(self.f.name)

    def test_parses_events(self):
        events = parse_windows_events(self.f.name)
        self.assertEqual(len(events), 2)

    def test_event_id(self):
        events = parse_windows_events(self.f.name)
        self.assertEqual(events[0]["event_id"], "4625")

    def test_log_type(self):
        events = parse_windows_events(self.f.name)
        self.assertTrue(all(e["log_type"] == "windows" for e in events))


class TestCSVParser(unittest.TestCase):
    def setUp(self):
        self.f = tempfile.NamedTemporaryFile(mode="w", suffix=".csv", delete=False)
        self.f.write(SAMPLE_CSV)
        self.f.close()

    def tearDown(self):
        os.unlink(self.f.name)

    def test_parses_events(self):
        events = parse_csv(self.f.name)
        self.assertEqual(len(events), 1)

    def test_log_type(self):
        events = parse_csv(self.f.name)
        self.assertEqual(events[0]["log_type"], "csv")


class TestParseDispatcher(unittest.TestCase):
    def test_invalid_type_raises(self):
        with self.assertRaises(ValueError):
            parse("/dev/null", "unknown_type")

    def test_missing_file_raises(self):
        with self.assertRaises(FileNotFoundError):
            parse("/nonexistent/file.log", "syslog")


if __name__ == "__main__":
    unittest.main()
