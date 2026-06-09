"""
splunk_client.py
----------------
Sends parsed events and alerts to a Splunk HTTP Event Collector (HEC) endpoint.
Configure credentials in .env (see .env.example).
"""

import json
import logging
import os
import time
from datetime import datetime
from typing import Optional

import urllib.request
import urllib.error
import ssl

logger = logging.getLogger(__name__)


class SplunkClient:
    """
    Lightweight Splunk HEC client (no third-party HTTP library required).

    Usage:
        client = SplunkClient.from_env()
        client.send_events(events)
        client.send_alerts(alerts)
    """

    def __init__(self, host: str, port: int, token: str,
                 index: str = "main", use_ssl: bool = True,
                 sourcetype: str = "siem_analyzer",
                 batch_size: int = 100,
                 verify_ssl: bool = True):
        self.host = host
        self.port = port
        self.token = token
        self.index = index
        self.use_ssl = use_ssl
        self.sourcetype = sourcetype
        self.batch_size = batch_size
        self.verify_ssl = verify_ssl

        scheme = "https" if use_ssl else "http"
        self.hec_url = f"{scheme}://{host}:{port}/services/collector/event"

    @classmethod
    def from_env(cls) -> "SplunkClient":
        """Create a SplunkClient from environment variables."""
        host = os.getenv("SPLUNK_HOST")
        token = os.getenv("SPLUNK_TOKEN")
        if not host or not token:
            raise EnvironmentError(
                "SPLUNK_HOST and SPLUNK_TOKEN must be set in environment or .env file."
            )
        return cls(
            host=host,
            port=int(os.getenv("SPLUNK_PORT", "8088")),
            token=token,
            index=os.getenv("SPLUNK_INDEX", "main"),
            use_ssl=os.getenv("SPLUNK_SSL", "true").lower() == "true",
            verify_ssl=os.getenv("SPLUNK_VERIFY_SSL", "true").lower() == "true",
        )

    def _post(self, payload: str) -> bool:
        """POST a raw JSON payload string to the HEC endpoint."""
        data = payload.encode("utf-8")
        headers = {
            "Authorization": f"Splunk {self.token}",
            "Content-Type": "application/json",
        }
        req = urllib.request.Request(self.hec_url, data=data, headers=headers, method="POST")

        ctx = ssl.create_default_context()
        if not self.verify_ssl:
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE

        try:
            with urllib.request.urlopen(req, context=ctx, timeout=10) as resp:
                body = resp.read().decode()
                result = json.loads(body)
                if result.get("text") == "Success":
                    return True
                logger.warning(f"Splunk HEC returned non-success: {body}")
                return False
        except urllib.error.HTTPError as e:
            logger.error(f"Splunk HEC HTTP error {e.code}: {e.read().decode()}")
            return False
        except Exception as e:
            logger.error(f"Splunk HEC connection error: {e}")
            return False

    def _build_hec_event(self, event_data: dict,
                         source: Optional[str] = None) -> dict:
        ts = event_data.get("timestamp")
        epoch = None
        if isinstance(ts, datetime):
            epoch = ts.timestamp()
        elif isinstance(ts, (int, float)):
            epoch = ts

        hec_event = {
            "index": self.index,
            "sourcetype": self.sourcetype,
            "event": event_data,
        }
        if epoch:
            hec_event["time"] = epoch
        if source:
            hec_event["source"] = source
        return hec_event

    def send_events(self, events: list[dict],
                    source: str = "siem_analyzer") -> int:
        """
        Send parsed log events to Splunk in batches.

        Returns:
            Number of events successfully sent.
        """
        if not events:
            return 0

        sent = 0
        for i in range(0, len(events), self.batch_size):
            batch = events[i: i + self.batch_size]
            # HEC accepts multiple events as newline-delimited JSON objects
            payload = "\n".join(
                json.dumps(self._build_hec_event(e, source),
                           default=str)
                for e in batch
            )
            if self._post(payload):
                sent += len(batch)
                logger.debug(f"Sent batch of {len(batch)} events to Splunk")
            else:
                logger.error(f"Failed to send batch {i // self.batch_size + 1}")

        logger.info(f"Splunk: {sent}/{len(events)} events sent")
        return sent

    def send_alerts(self, alerts: list[dict]) -> int:
        """
        Send enriched alerts to Splunk as high-priority events.

        Returns:
            Number of alerts successfully sent.
        """
        if not alerts:
            return 0

        enriched = []
        for alert in alerts:
            enriched.append({
                **alert,
                "alert": True,
                "ingested_at": datetime.utcnow().isoformat() + "Z",
                # Serialize datetime objects
                "first_seen": str(alert.get("first_seen")),
                "last_seen": str(alert.get("last_seen")),
            })

        payload = "\n".join(
            json.dumps(self._build_hec_event(a, "siem_analyzer_alerts"),
                       default=str)
            for a in enriched
        )
        success = self._post(payload)
        if success:
            logger.info(f"Splunk: {len(alerts)} alert(s) sent")
            return len(alerts)
        return 0

    def test_connection(self) -> bool:
        """Send a test event to verify HEC connectivity."""
        test = {"message": "SIEM Analyzer HEC connection test", "test": True,
                "timestamp": datetime.utcnow().isoformat()}
        payload = json.dumps(self._build_hec_event(test))
        ok = self._post(payload)
        if ok:
            logger.info("Splunk HEC connection test: PASSED")
        else:
            logger.error("Splunk HEC connection test: FAILED")
        return ok
