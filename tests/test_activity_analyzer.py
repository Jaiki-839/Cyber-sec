from datetime import datetime, timedelta

from cybershield.activity_analyzer import (
    detect_failed_logins, detect_unusual_login_time, detect_request_flooding,
    detect_sensitive_path_probing, analyze_events,
)
from cybershield.models import ActivityEvent


def test_failed_login_threshold_triggers():
    base = datetime(2026, 1, 1, 10, 0, 0)
    events = [
        ActivityEvent(timestamp=base + timedelta(seconds=i * 30), ip="1.2.3.4", action="login_failed")
        for i in range(5)
    ]
    findings = detect_failed_logins(events)
    assert len(findings) == 1
    assert findings[0].severity.value == "High"


def test_failed_login_below_threshold_no_alert():
    base = datetime(2026, 1, 1, 10, 0, 0)
    events = [
        ActivityEvent(timestamp=base + timedelta(seconds=i * 30), ip="1.2.3.4", action="login_failed")
        for i in range(4)
    ]
    assert detect_failed_logins(events) == []


def test_unusual_login_time_outside_window():
    events = [ActivityEvent(timestamp=datetime(2026, 1, 1, 3, 0, 0), user="alice", action="login_success")]
    findings = detect_unusual_login_time(events)
    assert len(findings) == 1
    assert findings[0].severity.value == "Medium"


def test_normal_login_time_no_alert():
    events = [ActivityEvent(timestamp=datetime(2026, 1, 1, 10, 0, 0), user="alice", action="login_success")]
    assert detect_unusual_login_time(events) == []


def test_request_flooding_triggers():
    base = datetime(2026, 1, 1, 10, 0, 0)
    events = [
        ActivityEvent(timestamp=base + timedelta(seconds=i), ip="9.9.9.9", action="request")
        for i in range(35)
    ]
    findings = detect_request_flooding(events)
    assert len(findings) == 1
    assert findings[0].severity.value == "High"


def test_sensitive_path_probing_triggers():
    base = datetime(2026, 1, 1, 10, 0, 0)
    events = [
        ActivityEvent(timestamp=base + timedelta(seconds=i), ip="8.8.8.8", path="/.env", action="request")
        for i in range(3)
    ]
    findings = detect_sensitive_path_probing(events)
    assert len(findings) == 1


def test_normal_activity_no_false_alerts():
    base = datetime(2026, 1, 1, 10, 0, 0)
    events = [
        ActivityEvent(timestamp=base + timedelta(minutes=i), ip="1.1.1.1", user="alice",
                      action="request", path="/dashboard")
        for i in range(10)
    ]
    events.append(ActivityEvent(timestamp=base, ip="1.1.1.1", user="alice", action="login_success", path="/login"))
    findings = analyze_events(events)
    assert findings == []
