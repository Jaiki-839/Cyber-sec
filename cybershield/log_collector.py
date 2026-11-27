"""Parses common log formats into normalized ActivityEvent records.

Supports:
 - Combined/common Apache/Nginx access log format
 - A simple JSON-lines auth-log format (one JSON object per line) used by
   the bundled demo data, with fields like timestamp/ip/user/action/status.
"""
from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path
from typing import Iterator

from .models import ActivityEvent

# Combined Log Format, e.g.:
# 127.0.0.1 - frank [10/Oct/2023:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326
ACCESS_LOG_RE = re.compile(
    r'(?P<ip>\S+) \S+ (?P<user>\S+) \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+) \S+" (?P<status>\d+) (?P<size>\S+)'
)

ACCESS_LOG_TIME_FMT = "%d/%b/%Y:%H:%M:%S %z"


def _parse_access_line(line: str) -> ActivityEvent | None:
    match = ACCESS_LOG_RE.search(line)
    if not match:
        return None
    d = match.groupdict()
    try:
        ts = datetime.strptime(d["time"], ACCESS_LOG_TIME_FMT)
    except ValueError:
        ts = None
    status = d["status"]
    action = "login_failed" if d["path"] in ("/login", "/signin") and status.startswith(("4", "401", "403")) else "request"
    if d["path"] in ("/login", "/signin") and status == "200":
        action = "login_success"
    user = None if d["user"] == "-" else d["user"]
    return ActivityEvent(
        timestamp=ts, ip=d["ip"], user=user, action=action,
        path=d["path"], status=status, raw=line.strip(),
    )


def _parse_json_line(line: str) -> ActivityEvent | None:
    try:
        obj = json.loads(line)
    except json.JSONDecodeError:
        return None
    ts_raw = obj.get("timestamp") or obj.get("time")
    ts = None
    if ts_raw:
        for fmt in ("%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S%z"):
            try:
                ts = datetime.strptime(ts_raw, fmt)
                break
            except ValueError:
                continue
    return ActivityEvent(
        timestamp=ts,
        ip=obj.get("ip"),
        user=obj.get("user"),
        action=obj.get("action"),
        path=obj.get("path"),
        status=str(obj.get("status", "")),
        raw=line.strip(),
    )


def parse_log_file(path: Path) -> list[ActivityEvent]:
    events: list[ActivityEvent] = []
    with open(path, "r", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            event = _parse_json_line(line) if line.startswith("{") else _parse_access_line(line)
            if event:
                events.append(event)
    return events


def follow_log_file(path: Path) -> Iterator[ActivityEvent]:
    """Yield new events as they're appended to the file (for `watch` mode)."""
    with open(path, "r", errors="ignore") as f:
        f.seek(0, 2)  # seek to end
        while True:
            line = f.readline()
            if not line:
                continue
            line = line.strip()
            if not line:
                continue
            event = _parse_json_line(line) if line.startswith("{") else _parse_access_line(line)
            if event:
                yield event
