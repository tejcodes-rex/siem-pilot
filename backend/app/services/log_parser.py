"""
Log parsing service for multiple log formats
"""
import logging
import json
import re
from typing import Dict, Any, Optional
from datetime import datetime
import dateutil.parser
from app.utils.severity import normalize_severity

logger = logging.getLogger(__name__)


class LogParser:
    """Multi-format log parser"""

    def __init__(self):
        """Initialize log parser"""
        # Common syslog pattern
        self.syslog_pattern = re.compile(
            r'<(?P<priority>\d+)>(?P<timestamp>\w+\s+\d+\s+\d+:\d+:\d+)\s+'
            r'(?P<hostname>\S+)\s+(?P<process>\S+?)(\[(?P<pid>\d+)\])?:\s*'
            r'(?P<message>.+)'
        )

        # SSH auth pattern
        self.ssh_pattern = re.compile(
            r'(?P<action>Failed|Accepted)\s+(?P<method>\w+)\s+for\s+'
            r'(?P<username>\S+)\s+from\s+(?P<source_ip>[\d.]+)'
        )

        # Firewall pattern
        self.firewall_pattern = re.compile(
            r'(?P<action>ACCEPT|REJECT|DROP).*?'
            r'SRC=(?P<source_ip>[\d.]+).*?'
            r'DST=(?P<destination_ip>[\d.]+).*?'
            r'PROTO=(?P<protocol>\w+)'
        )

    async def parse(self, log_line: str, source: str = "unknown") -> Dict[str, Any]:
        """
        Parse a log line and return structured data

        Args:
            log_line: Raw log line
            source: Log source identifier

        Returns:
            Parsed log dictionary
        """
        # Try to detect format and parse
        parsed = {
            "raw": log_line,
            "source": source,
            "timestamp": datetime.utcnow().isoformat(),
            "parsed": {},
            "normalized": {}
        }

        # Try JSON first
        json_parsed = await self._parse_json(log_line)
        if json_parsed:
            parsed.update(json_parsed)
            return parsed

        # Try syslog format
        syslog_parsed = await self._parse_syslog(log_line)
        if syslog_parsed:
            parsed.update(syslog_parsed)
            return parsed

        # Try CEF format
        cef_parsed = await self._parse_cef(log_line)
        if cef_parsed:
            parsed.update(cef_parsed)
            return parsed

        # Fallback: basic parsing
        parsed["message"] = log_line
        parsed["log_type"] = "unstructured"

        return parsed

    async def _parse_json(self, log_line: str) -> Optional[Dict[str, Any]]:
        """Parse JSON log format"""
        try:
            data = json.loads(log_line)

            result = {
                "log_type": "json",
                "parsed": data,
                "message": data.get("message", str(data))
            }

            # Extract common fields
            if "timestamp" in data:
                result["timestamp"] = data["timestamp"]
            if "level" in data:
                result["severity"] = data["level"]
            if "hostname" in data or "host" in data:
                result["hostname"] = data.get("hostname") or data.get("host")
            if "source_ip" in data or "src_ip" in data:
                result["source_ip"] = data.get("source_ip") or data.get("src_ip")

            # Normalize fields
            result["normalized"] = await self._normalize_fields(result)

            return result

        except (json.JSONDecodeError, TypeError):
            return None

    async def _parse_syslog(self, log_line: str) -> Optional[Dict[str, Any]]:
        """Parse syslog format"""
        match = self.syslog_pattern.match(log_line)
        if not match:
            return None

        data = match.groupdict()

        result = {
            "log_type": "syslog",
            "parsed": data,
            "message": data.get("message", ""),
            "hostname": data.get("hostname"),
            "process": data.get("process")
        }

        # Parse timestamp
        if data.get("timestamp"):
            try:
                timestamp = dateutil.parser.parse(data["timestamp"])
                result["timestamp"] = timestamp.isoformat()
            except Exception as e:
                logger.debug(f"Failed to parse syslog timestamp: {e}")

        # Parse priority
        if data.get("priority"):
            priority = int(data["priority"])
            facility = priority >> 3
            severity = priority & 0x07
            result["facility"] = facility
            result["severity"] = self._map_syslog_severity(severity)

        # Check for SSH authentication
        ssh_match = self.ssh_pattern.search(data.get("message", ""))
        if ssh_match:
            ssh_data = ssh_match.groupdict()
            result["event_type"] = "authentication"
            result["parsed"].update(ssh_data)
            result["source_ip"] = ssh_data.get("source_ip")
            result["username"] = ssh_data.get("username")

        # Check for firewall events
        fw_match = self.firewall_pattern.search(data.get("message", ""))
        if fw_match:
            fw_data = fw_match.groupdict()
            result["event_type"] = "firewall"
            result["parsed"].update(fw_data)
            result["source_ip"] = fw_data.get("source_ip")
            result["destination_ip"] = fw_data.get("destination_ip")

        # Normalize fields
        result["normalized"] = await self._normalize_fields(result)

        return result

    async def _parse_cef(self, log_line: str) -> Optional[Dict[str, Any]]:
        """Parse CEF (Common Event Format)"""
        if not log_line.startswith("CEF:"):
            return None

        parts = log_line.split("|")
        if len(parts) < 8:
            return None

        result = {
            "log_type": "cef",
            "parsed": {
                "version": parts[0].replace("CEF:", ""),
                "device_vendor": parts[1],
                "device_product": parts[2],
                "device_version": parts[3],
                "signature_id": parts[4],
                "name": parts[5],
                "severity": parts[6]
            },
            "message": parts[5],
            "severity": parts[6]
        }

        # Parse extension fields
        if len(parts) > 7:
            extension = parts[7]
            ext_fields = {}
            for field in extension.split():
                if "=" in field:
                    key, value = field.split("=", 1)
                    ext_fields[key] = value

            result["parsed"]["extension"] = ext_fields

            # Extract common fields
            if "src" in ext_fields:
                result["source_ip"] = ext_fields["src"]
            if "dst" in ext_fields:
                result["destination_ip"] = ext_fields["dst"]
            if "suser" in ext_fields:
                result["username"] = ext_fields["suser"]

        # Normalize fields
        result["normalized"] = await self._normalize_fields(result)

        return result

    async def _normalize_fields(self, parsed_log: Dict[str, Any]) -> Dict[str, Any]:
        """Normalize fields to common schema"""
        normalized = {}

        # Normalize timestamp
        if "timestamp" in parsed_log:
            normalized["@timestamp"] = parsed_log["timestamp"]

        # Normalize severity using utility
        if "severity" in parsed_log:
            normalized["severity"] = normalize_severity(parsed_log["severity"])

        # Normalize IP addresses
        if "source_ip" in parsed_log:
            normalized["source.ip"] = parsed_log["source_ip"]
        if "destination_ip" in parsed_log:
            normalized["destination.ip"] = parsed_log["destination_ip"]

        # Normalize user
        if "username" in parsed_log:
            normalized["user.name"] = parsed_log["username"]

        # Normalize host
        if "hostname" in parsed_log:
            normalized["host.name"] = parsed_log["hostname"]

        return normalized

    def _map_syslog_severity(self, severity: int) -> str:
        """Map syslog severity number to string using utility"""
        return normalize_severity(severity)
