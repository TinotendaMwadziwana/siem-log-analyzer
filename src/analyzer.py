"""
analyzer.py
-----------
Main CLI entry point for the SIEM Log Analyzer.

Usage:
    python src/analyzer.py --file <path> --type <syslog|windows|apache|csv>
                           [--config config.yaml] [--ioc ioc_list.csv]
                           [--splunk] [--report html,json] [--output reports/]
"""

import argparse
import logging
import os
import sys
import time
from pathlib import Path

# Allow running from project root or src/
sys.path.insert(0, str(Path(__file__).parent))

from parser import parse
from detector import run_detections
from ioc_matcher import IOCMatcher
from mitre_mapper import enrich_alerts
from report_generator import generate_reports

# Optional: load .env if python-dotenv is available
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass


def setup_logging(verbose: bool = False):
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
        datefmt="%Y-%m-%d %H:%M:%S",
        level=level,
    )


def print_summary(alerts, ioc_matches, meta, output_paths):
    total = meta.get("total_events", 0)
    duration = meta.get("duration_seconds", 0)

    print("\n" + "═" * 56)
    print("  SIEM LOG ANALYSIS REPORT")
    print(f"  Generated: {__import__('datetime').datetime.utcnow().strftime('%Y-%m-%d %H:%M:%S UTC')}")
    print("═" * 56)
    print(f"  File       : {meta.get('filename')}")
    print(f"  Log Type   : {meta.get('log_type', '').upper()}")
    print(f"  Events     : {total:,}")
    print(f"  Threats    : {len(alerts)}")
    print(f"  IOC Matches: {len(ioc_matches)}")
    print(f"  Duration   : {duration:.2f}s")
    print("─" * 56)

    if not alerts:
        print("  ✅  No threats detected.\n")
    else:
        for a in alerts:
            sev = a.get("severity", "?")
            rule = a.get("rule", "Unknown")
            tid = a.get("mitre_technique", "")
            tname = a.get("mitre_name", "")
            print(f"\n  [{sev}] {rule} ({tid} — {tname})")
            print(f"    {a.get('description','')}")
            ips = ", ".join(a.get("source_ips") or []) or "—"
            print(f"    Source IPs : {ips}")
            print(f"    Events     : {a.get('event_count')}")

    if ioc_matches:
        print("\n  🎯 IOC MATCHES")
        print("  ─────────────")
        for m in ioc_matches[:10]:
            ioc = m.get("ioc", {})
            print(f"  [{ioc.get('severity')}] {m.get('matched_value')} "
                  f"({ioc.get('type','').upper()}) — {ioc.get('description','')}")
        if len(ioc_matches) > 10:
            print(f"  ... and {len(ioc_matches) - 10} more (see report)")

    if output_paths:
        print("\n  📄 REPORTS")
        for p in output_paths:
            print(f"     {p}")

    print("\n" + "═" * 56 + "\n")


def main():
    parser = argparse.ArgumentParser(
        description="SIEM Log Analyzer & Threat Detector",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python src/analyzer.py --file samples/sample_syslog.log --type syslog
  python src/analyzer.py --file samples/sample_windows_events.json --type windows --splunk
  python src/analyzer.py --file samples/sample_apache.log --type apache --report html,json
        """
    )
    parser.add_argument("--file", required=True, help="Path to log file to analyze")
    parser.add_argument("--type", required=True,
                        choices=["syslog", "windows", "apache", "nginx", "csv"],
                        help="Log format type")
    parser.add_argument("--config", default="config.yaml",
                        help="Path to config.yaml (default: config.yaml)")
    parser.add_argument("--ioc", default="ioc_list.csv",
                        help="Path to IOC list CSV (default: ioc_list.csv)")
    parser.add_argument("--splunk", action="store_true",
                        help="Forward events and alerts to Splunk HEC")
    parser.add_argument("--report", default="html,json",
                        help="Comma-separated report formats: html,json (default: html,json)")
    parser.add_argument("--output", default="reports",
                        help="Output directory for reports (default: reports/)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Enable verbose/debug logging")

    args = parser.parse_args()
    setup_logging(args.verbose)
    logger = logging.getLogger("analyzer")

    # ── 1. Parse ──────────────────────────────────────────────
    logger.info(f"Parsing {args.file} as {args.type} ...")
    t0 = time.time()
    events = parse(args.file, args.type)
    logger.info(f"Parsed {len(events):,} events")

    # ── 2. Detect threats ─────────────────────────────────────
    logger.info("Running threat detection rules ...")
    alerts = run_detections(events, args.config)
    alerts = enrich_alerts(alerts)
    logger.info(f"Detection complete: {len(alerts)} alert(s)")

    # ── 3. IOC matching ───────────────────────────────────────
    logger.info("Running IOC matching ...")
    matcher = IOCMatcher(args.ioc)
    ioc_matches = matcher.match_all(events)
    logger.info(f"IOC matching complete: {len(ioc_matches)} match(es)")

    duration = time.time() - t0

    meta = {
        "filename": Path(args.file).name,
        "filepath": args.file,
        "log_type": args.type,
        "total_events": len(events),
        "duration_seconds": round(duration, 3),
        "config": args.config,
    }

    # ── 4. Reports ────────────────────────────────────────────
    formats = [f.strip() for f in args.report.split(",") if f.strip()]
    output_paths = generate_reports(alerts, ioc_matches, meta,
                                    output_dir=args.output, formats=formats)

    # ── 5. Splunk forwarding ──────────────────────────────────
    if args.splunk:
        try:
            from splunk_client import SplunkClient
            client = SplunkClient.from_env()
            if client.test_connection():
                client.send_events(events[:500])   # cap for demo; remove in production
                client.send_alerts(alerts)
            else:
                logger.error("Splunk HEC connection failed. Check .env credentials.")
        except EnvironmentError as e:
            logger.error(f"Splunk config error: {e}")
        except Exception as e:
            logger.error(f"Splunk forwarding error: {e}", exc_info=args.verbose)

    # ── 6. Console summary ────────────────────────────────────
    print_summary(alerts, ioc_matches, meta, output_paths)

    # Exit code: 1 if threats found (useful for CI/pipeline integration)
    sys.exit(1 if alerts or ioc_matches else 0)


if __name__ == "__main__":
    main()
