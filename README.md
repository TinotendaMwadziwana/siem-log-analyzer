# 🔍 SIEM Log Analyzer & Threat Detector

A Python-based security tool that parses, analyzes, and detects threats in log files — with optional Splunk integration for enterprise SIEM environments. Built to support SOC analysts, IT auditors, and cybersecurity professionals in identifying Indicators of Compromise (IOCs), anomalous behavior, and policy violations.

---

## 📌 Features

- **Multi-format log parsing** — supports Syslog, Windows Event Logs (EVTX/JSON), Apache/Nginx access logs, and generic CSV logs
- **Threat detection engine** — rule-based detection for brute force, privilege escalation, lateral movement, and data exfiltration patterns
- **IOC matching** — cross-references IPs, domains, and hashes against known malicious indicators (local or via threat intel feeds)
- **MITRE ATT&CK mapping** — maps detected events to ATT&CK techniques (T-codes)
- **Splunk integration** — ships alerts and parsed events directly to a Splunk HTTP Event Collector (HEC)
- **HTML & JSON reports** — generates timestamped audit-ready reports for each analysis run
- **CLI interface** — simple command-line tool, easy to integrate into pipelines or cron jobs

---

## 🗂️ Project Structure

```
siem-log-analyzer/
├── src/
│   ├── analyzer.py          # Core orchestration engine
│   ├── parser.py            # Log parsers (syslog, evtx, apache, csv)
│   ├── detector.py          # Threat detection rules engine
│   ├── ioc_matcher.py       # IOC matching against threat intel
│   ├── mitre_mapper.py      # MITRE ATT&CK technique mapper
│   ├── splunk_client.py     # Splunk HEC integration
│   └── report_generator.py  # HTML + JSON report builder
├── tests/
│   ├── test_parser.py
│   ├── test_detector.py
│   └── test_ioc_matcher.py
├── samples/
│   ├── sample_syslog.log
│   ├── sample_apache.log
│   └── sample_windows_events.json
├── docs/
│   └── architecture.md
├── reports/                 # Auto-generated reports (git-ignored)
├── config.yaml              # Detection rules and thresholds
├── ioc_list.csv             # Known malicious IPs, domains, hashes
├── requirements.txt
├── .env.example
├── .gitignore
└── README.md
```

---

## ⚙️ Installation

```bash
# Clone the repository
git clone https://github.com/TinotendaMwadziwana/siem-log-analyzer.git
cd siem-log-analyzer

# Create a virtual environment
python3 -m venv venv
source venv/bin/activate  # Windows: venv\Scripts\activate

# Install dependencies
pip install -r requirements.txt

# Copy and configure environment variables
cp .env.example .env
```

---

## 🚀 Usage

### Analyze a log file

```bash
# Analyze a syslog file
python src/analyzer.py --file samples/sample_syslog.log --type syslog

# Analyze Windows event logs
python src/analyzer.py --file samples/sample_windows_events.json --type windows

# Analyze Apache access logs
python src/analyzer.py --file samples/sample_apache.log --type apache
```

### Enable Splunk forwarding

```bash
python src/analyzer.py --file samples/sample_syslog.log --type syslog --splunk
```

### Generate HTML report only

```bash
python src/analyzer.py --file samples/sample_syslog.log --type syslog --report html
```

---

## 🛡️ Detection Rules

Detections are configured in `config.yaml`. Current built-in rules:

| Rule | MITRE Technique | Description |
|------|----------------|-------------|
| Brute Force Login | T1110 | >5 failed logins from same IP within 60s |
| Privilege Escalation | T1078 | `sudo` / `su` usage outside business hours |
| Lateral Movement | T1021 | SSH logins across multiple internal hosts |
| Data Exfiltration | T1041 | Outbound traffic to known malicious IPs |
| Persistence | T1053 | Cron job or scheduled task creation |
| Defense Evasion | T1070 | Log clearing or audit log tampering |
| Suspicious Process | T1059 | Shell spawned from unusual parent process |

---

## 🔗 Splunk Integration

Set your Splunk HEC credentials in `.env`:

```env
SPLUNK_HOST=your-splunk-instance.example.com
SPLUNK_PORT=8088
SPLUNK_TOKEN=your-hec-token
SPLUNK_INDEX=main
SPLUNK_SSL=true
```

Events are forwarded with sourcetype `siem_analyzer` and include the original log entry, parsed fields, detected rule name, severity, and MITRE ATT&CK technique ID.

---

## 📊 Sample Report Output

```
╔══════════════════════════════════════════════════╗
║         SIEM Log Analysis Report                 ║
║         Generated: 2025-06-09 14:32:01           ║
╚══════════════════════════════════════════════════╝

File Analyzed : samples/sample_syslog.log
Log Type      : syslog
Total Events  : 1,247
Threats Found : 8
IOC Matches   : 3
Duration      : 0.84s

DETECTIONS:
─────────────────────────────────────────────────
[CRITICAL] Brute Force Login (T1110)
  Source IP : 192.168.1.105
  Target    : root@webserver-01
  Count     : 23 failed attempts in 45s
  Timestamp : 2025-06-09 13:14:22

[HIGH] Lateral Movement via SSH (T1021)
  Source IP : 10.0.0.45
  Targets   : db-server-02, app-server-01, backup-01
  Timestamp : 2025-06-09 13:17:55
...
```

---

## 🧪 Running Tests

```bash
pytest tests/ -v
```

---

## 📐 Architecture

See [docs/architecture.md](docs/architecture.md) for a full breakdown of the data flow and component design.

---

## 🔧 Configuration

Edit `config.yaml` to tune detection thresholds, add custom rules, or disable specific detections:

```yaml
rules:
  brute_force:
    enabled: true
    threshold: 5        # failed attempts
    window_seconds: 60
  privilege_escalation:
    enabled: true
    business_hours: "08:00-18:00"
```

---

## 📄 License

MIT License — see [LICENSE](LICENSE) for details.

---

## 👤 Author

**Tinotenda Edington Mwadziwana**  
CISA | M.S. Cybersecurity  
[GitHub](https://github.com/TinotendaMwadziwana) · [LinkedIn](https://linkedin.com)
