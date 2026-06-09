"""
ioc_matcher.py
--------------
Matches parsed log events against a list of known Indicators of Compromise (IOCs).
Supports IP addresses, domain names, and file hashes (MD5/SHA1/SHA256).

IOC list format (ioc_list.csv):
    type, value, description, source, severity
    ip, 192.0.2.1, Known C2 server, ThreatFox, CRITICAL
    domain, evil.example.com, Phishing domain, OSINT, HIGH
    hash, d41d8cd98f00b204e9800998ecf8427e, Malware sample, VirusTotal, HIGH
"""

import csv
import hashlib
import logging
import re
from pathlib import Path

logger = logging.getLogger(__name__)

HASH_RE = re.compile(r'\b([a-fA-F0-9]{32}|[a-fA-F0-9]{40}|[a-fA-F0-9]{64})\b')
DOMAIN_RE = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b')
IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')


class IOCMatcher:
    """Loads IOC list and matches events against it."""

    def __init__(self, ioc_path: str = "ioc_list.csv"):
        self.ioc_path = ioc_path
        self.iocs: dict[str, dict] = {}   # value -> IOC record
        self._load()

    def _load(self):
        path = Path(self.ioc_path)
        if not path.exists():
            logger.warning(f"IOC list not found at {self.ioc_path}. IOC matching disabled.")
            return

        with open(path, newline="", errors="replace") as f:
            reader = csv.DictReader(f)
            for row in reader:
                ioc_type = row.get("type", "").strip().lower()
                value = row.get("value", "").strip().lower()
                if ioc_type and value:
                    self.iocs[value] = {
                        "type": ioc_type,
                        "value": value,
                        "description": row.get("description", "").strip(),
                        "source": row.get("source", "").strip(),
                        "severity": row.get("severity", "HIGH").strip().upper(),
                    }
        logger.info(f"Loaded {len(self.iocs)} IOCs from {self.ioc_path}")

    def match_event(self, event: dict) -> list[dict]:
        """Return list of IOC matches found in a single event."""
        matches = []
        text = " ".join(str(v) for v in event.values() if v).lower()

        # Extract candidates from the event text
        ips = IP_RE.findall(text)
        domains = DOMAIN_RE.findall(text)
        hashes = HASH_RE.findall(text)

        for candidate in set(ips + domains + hashes):
            candidate_lower = candidate.lower()
            if candidate_lower in self.iocs:
                matches.append({
                    "matched_value": candidate,
                    "ioc": self.iocs[candidate_lower],
                    "event_timestamp": event.get("timestamp"),
                    "event_source_ip": event.get("source_ip"),
                    "event_hostname": event.get("hostname"),
                    "raw": event.get("raw", "")[:300],
                })

        return matches

    def match_all(self, events: list[dict]) -> list[dict]:
        """
        Match all events against IOC list.

        Returns:
            List of IOC match dicts, deduplicated by (matched_value, event raw).
        """
        if not self.iocs:
            return []

        all_matches = []
        seen = set()

        for event in events:
            for match in self.match_event(event):
                key = (match["matched_value"], match["raw"][:100])
                if key not in seen:
                    seen.add(key)
                    all_matches.append(match)

        logger.info(f"IOC matching complete: {len(all_matches)} match(es) found")
        return all_matches

    def reload(self):
        """Reload IOC list from disk (useful for long-running processes)."""
        self.iocs = {}
        self._load()

    @staticmethod
    def hash_file(filepath: str, algorithm: str = "sha256") -> str:
        """Compute hash of a file for comparison against IOC hash list."""
        h = hashlib.new(algorithm)
        with open(filepath, "rb") as f:
            for chunk in iter(lambda: f.read(8192), b""):
                h.update(chunk)
        return h.hexdigest()
