# Architecture

## Data Flow

```
Log File (syslog / Windows / Apache / CSV)
          │
          ▼
     [ parser.py ]
     Normalizes all log formats into
     consistent event dicts
          │
          ├──────────────────────────────────────┐
          ▼                                      ▼
  [ detector.py ]                        [ ioc_matcher.py ]
  Rule-based threat detection            Cross-references IPs,
  (brute force, lateral movement,        domains, and hashes
  privilege escalation, etc.)            against known bad IOCs
          │                                      │
          └──────────────┬───────────────────────┘
                         ▼
                 [ mitre_mapper.py ]
                 Enriches alerts with
                 ATT&CK technique metadata
                         │
               ┌─────────┴──────────┐
               ▼                    ▼
      [ report_generator.py ]  [ splunk_client.py ]
      HTML + JSON reports       Ships events/alerts
      written to reports/       to Splunk HEC
```

## Component Descriptions

### `parser.py`
Accepts a file path and log type. Returns a list of normalized event dicts with
consistent keys: `timestamp`, `source_ip`, `user`, `hostname`, `process`,
`event_id`, `message`, `raw`, `log_type`.

Supported formats:
- **syslog** — RFC 3164/5424 (Linux/Unix system logs)
- **windows** — JSON-exported Windows Event Logs (EventID, TimeCreated, etc.)
- **apache/nginx** — Combined Log Format access logs
- **csv** — Generic CSV with auto-detected timestamp/IP/user columns

### `detector.py`
Loads rules from `config.yaml`. Each rule function receives the full event list
and its rule config block, returning zero or more alert dicts. Sliding window
logic is used for time-based detections (brute force, lateral movement).

### `ioc_matcher.py`
Loads `ioc_list.csv` at startup. For each event, extracts IP addresses, FQDNs,
and hashes from the message text using regex, then performs O(1) dict lookups
against the loaded IOC set.

### `mitre_mapper.py`
Pure lookup module. Maps technique IDs (T1110, T1021, etc.) to ATT&CK names,
tactics, descriptions, and URLs. Stateless — no I/O.

### `splunk_client.py`
Uses Python's built-in `urllib` (no third-party HTTP dependencies). Sends events
and alerts to Splunk HEC as newline-delimited JSON. Batches events per
`batch_size` config to avoid oversized payloads.

### `report_generator.py`
Builds self-contained HTML reports (no CDN dependencies) and structured JSON
reports. Reports are timestamped and written to the configured output directory.

### `analyzer.py`
CLI entry point. Orchestrates the pipeline, handles argument parsing, logging
setup, and exit codes (exit 1 if threats found — enables CI/pipeline integration).
