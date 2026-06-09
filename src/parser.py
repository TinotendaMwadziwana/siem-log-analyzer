"""
parser.py
---------
Log file parsers for syslog, Windows Event Log (JSON), Apache/Nginx access logs, and CSV.
Each parser returns a list of normalized event dicts with consistent fields.
"""

import re
import json
import csv
import logging
from datetime import datetime
from pathlib import Path

logger = logging.getLogger(__name__)

# Normalized event keys used across all parsers
FIELDS = ["timestamp", "source_ip", "user", "hostname", "process",
          "event_id", "message", "raw", "log_type"]


def normalize(overrides: dict) -> dict:
    """Return a base event dict with defaults, updated by overrides."""
    base = {f: None for f in FIELDS}
    base.update(overrides)
    return base


# ─────────────────────────────────────────────
# Syslog Parser  (RFC 3164 / RFC 5424)
# ─────────────────────────────────────────────
SYSLOG_RE = re.compile(
    r'^(?P<month>\w{3})\s+(?P<day>\d+)\s+(?P<time>\d{2}:\d{2}:\d{2})\s+'
    r'(?P<hostname>\S+)\s+(?P<process>\S+?)(?:\[(?P<pid>\d+)\])?:\s+'
    r'(?P<message>.+)$'
)

IP_RE = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')
USER_RE = re.compile(r'(?:user|for|from)\s+(\w+)', re.IGNORECASE)


def parse_syslog(filepath: str) -> list[dict]:
    events = []
    year = datetime.now().year
    with open(filepath, "r", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            m = SYSLOG_RE.match(line)
            if m:
                ts_str = f"{m.group('month')} {m.group('day')} {year} {m.group('time')}"
                try:
                    ts = datetime.strptime(ts_str, "%b %d %Y %H:%M:%S")
                except ValueError:
                    ts = None
                msg = m.group("message")
                ips = IP_RE.findall(msg)
                users = USER_RE.findall(msg)
                events.append(normalize({
                    "timestamp": ts,
                    "hostname": m.group("hostname"),
                    "process": m.group("process"),
                    "source_ip": ips[0] if ips else None,
                    "user": users[0] if users else None,
                    "message": msg,
                    "raw": line,
                    "log_type": "syslog",
                }))
            else:
                logger.debug(f"Syslog line {lineno} did not match pattern: {line[:80]}")
    logger.info(f"Parsed {len(events)} syslog events from {filepath}")
    return events


# ─────────────────────────────────────────────
# Windows Event Log Parser (JSON export)
# ─────────────────────────────────────────────
def parse_windows_events(filepath: str) -> list[dict]:
    events = []
    with open(filepath, "r", errors="replace") as f:
        try:
            data = json.load(f)
        except json.JSONDecodeError as e:
            logger.error(f"Failed to parse Windows event JSON: {e}")
            return events

    if isinstance(data, dict):
        data = [data]

    for entry in data:
        ts = None
        raw_ts = entry.get("TimeCreated") or entry.get("timestamp") or entry.get("TimeGenerated")
        if raw_ts:
            for fmt in ("%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%d %H:%M:%S"):
                try:
                    ts = datetime.strptime(raw_ts[:26], fmt)
                    break
                except ValueError:
                    continue

        message = (entry.get("Message") or entry.get("message") or
                   entry.get("EventData", {}).get("Data", "") or "")
        if isinstance(message, list):
            message = " | ".join(str(x) for x in message)

        ips = IP_RE.findall(str(message))
        events.append(normalize({
            "timestamp": ts,
            "hostname": entry.get("Computer") or entry.get("hostname"),
            "user": (entry.get("SubjectUserName") or
                     entry.get("TargetUserName") or
                     entry.get("user")),
            "event_id": str(entry.get("EventID") or entry.get("Id") or ""),
            "source_ip": ips[0] if ips else entry.get("IpAddress"),
            "message": str(message)[:500],
            "raw": json.dumps(entry),
            "log_type": "windows",
        }))

    logger.info(f"Parsed {len(events)} Windows events from {filepath}")
    return events


# ─────────────────────────────────────────────
# Apache / Nginx Access Log Parser
# ─────────────────────────────────────────────
APACHE_RE = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+(?P<user>\S+)\s+'
    r'\[(?P<time>[^\]]+)\]\s+'
    r'"(?P<method>\S+)\s+(?P<path>\S+)\s+\S+"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<agent>[^"]*)")?'
)

APACHE_TS_FMT = "%d/%b/%Y:%H:%M:%S %z"


def parse_apache(filepath: str) -> list[dict]:
    events = []
    with open(filepath, "r", errors="replace") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line:
                continue
            m = APACHE_RE.match(line)
            if m:
                ts = None
                try:
                    ts = datetime.strptime(m.group("time"), APACHE_TS_FMT).replace(tzinfo=None)
                except ValueError:
                    pass
                events.append(normalize({
                    "timestamp": ts,
                    "source_ip": m.group("ip"),
                    "user": m.group("user") if m.group("user") != "-" else None,
                    "message": (f'{m.group("method")} {m.group("path")} '
                                f'HTTP {m.group("status")} size={m.group("size")}'),
                    "raw": line,
                    "log_type": "apache",
                }))
            else:
                logger.debug(f"Apache line {lineno} did not match: {line[:80]}")
    logger.info(f"Parsed {len(events)} Apache events from {filepath}")
    return events


# ─────────────────────────────────────────────
# Generic CSV Log Parser
# ─────────────────────────────────────────────
def parse_csv(filepath: str) -> list[dict]:
    events = []
    with open(filepath, newline="", errors="replace") as f:
        reader = csv.DictReader(f)
        for row in reader:
            row_lower = {k.lower().strip(): v for k, v in row.items()}
            ts = None
            for key in ("timestamp", "time", "datetime", "date"):
                if row_lower.get(key):
                    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S",
                                "%m/%d/%Y %H:%M:%S", "%d/%m/%Y %H:%M:%S"):
                        try:
                            ts = datetime.strptime(row_lower[key].strip(), fmt)
                            break
                        except ValueError:
                            continue
                    if ts:
                        break

            message = (row_lower.get("message") or row_lower.get("msg") or
                       row_lower.get("description") or str(dict(row_lower)))

            events.append(normalize({
                "timestamp": ts,
                "source_ip": row_lower.get("source_ip") or row_lower.get("src_ip") or row_lower.get("ip"),
                "user": row_lower.get("user") or row_lower.get("username") or row_lower.get("account"),
                "hostname": row_lower.get("hostname") or row_lower.get("host") or row_lower.get("computer"),
                "event_id": row_lower.get("event_id") or row_lower.get("eventid"),
                "message": str(message)[:500],
                "raw": str(dict(row)),
                "log_type": "csv",
            }))
    logger.info(f"Parsed {len(events)} CSV events from {filepath}")
    return events


# ─────────────────────────────────────────────
# Parser dispatcher
# ─────────────────────────────────────────────
PARSERS = {
    "syslog": parse_syslog,
    "windows": parse_windows_events,
    "apache": parse_apache,
    "nginx": parse_apache,   # nginx uses the same combined log format
    "csv": parse_csv,
}


def parse(filepath: str, log_type: str) -> list[dict]:
    """
    Parse a log file by type.

    Args:
        filepath: Path to the log file.
        log_type: One of 'syslog', 'windows', 'apache', 'nginx', 'csv'.

    Returns:
        List of normalized event dicts.
    """
    if not Path(filepath).exists():
        raise FileNotFoundError(f"Log file not found: {filepath}")

    log_type = log_type.lower()
    if log_type not in PARSERS:
        raise ValueError(f"Unsupported log type '{log_type}'. "
                         f"Choose from: {', '.join(PARSERS.keys())}")

    return PARSERS[log_type](filepath)
