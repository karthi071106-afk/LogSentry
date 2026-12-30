from datetime import datetime, timedelta
from src.detector import detect_brute_force


def test_detect_brute_force():

    events = [
        {
            "timestamp": datetime(2026, 12, 30, 10, 0, 0),
            "ip": "192.168.1.10",
            "username": "admin",
            "status": "FAILED"
        },
        {
            "timestamp": datetime(2026, 12, 30, 10, 0, 20),
            "ip": "192.168.1.10",
            "username": "admin",
            "status": "FAILED"
        },
        {
            "timestamp": datetime(2026, 12, 30, 10, 0, 40),
            "ip": "192.168.1.10",
            "username": "admin",
            "status": "FAILED"
        },
        {
            "timestamp": datetime(2026, 12, 30, 10, 1, 0),
            "ip": "192.168.1.10",
            "username": "admin",
            "status": "FAILED"
        },
        {
            "timestamp": datetime(2026, 12, 30, 10, 1, 30),
            "ip": "192.168.1.10",
            "username": "admin",
            "status": "FAILED"
        }
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["ip"] == "192.168.1.10"
    assert alerts[0]["username"] == "admin"
    assert alerts[0]["failures"] == 5

def test_no_alert_for_slow_attempts():

    events = [
        {
            "timestamp": datetime(2026, 12, 30, 10, 0, 0),
            "ip": "192.168.1.30",
            "username": "root",
            "status": "FAILED"
        },
        {
            "timestamp": datetime(2026, 12, 30, 10, 15, 0),
            "ip": "192.168.1.30",
            "username": "root",
            "status": "FAILED"
        },
        {
            "timestamp": datetime(2026, 12, 30, 10, 30, 0),
            "ip": "192.168.1.30",
            "username": "root",
            "status": "FAILED"
        },
        {
            "timestamp": datetime(2026, 12, 30, 10, 45, 0),
            "ip": "192.168.1.30",
            "username": "root",
            "status": "FAILED"
        },
        {
            "timestamp": datetime(2026, 12, 30, 11, 0, 0),
            "ip": "192.168.1.30",
            "username": "root",
            "status": "FAILED"
        }
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 0

def test_successful_logins_no_alert():

    events = [
        {
            "timestamp": datetime(2026, 12, 30, 10, 0, 0),
            "ip": "192.168.1.40",
            "username": "user1",
            "status": "SUCCESS"
        }
    ]

    alerts = detect_brute_force(events)

    assert len(alerts) == 0

def test_four_failures_no_alert():

    events = []

    start_time = datetime(2026, 12, 30, 10, 0, 0)

    for i in range(4):

        events.append({
            "timestamp": start_time + timedelta(seconds=i * 20),
            "ip": "192.168.1.50",
            "username": "admin",
            "status": "FAILED"
        })

    alerts = detect_brute_force(events)

    assert len(alerts) == 0

def test_different_ips_not_combined():

    events = []

    for i in range(5):

        events.append({
            "timestamp": datetime(2026, 12, 30, 10, i * 10, 0),
            "ip": f"192.168.1.{i + 60}",
            "username": "admin",
            "status": "FAILED"
        })

    alerts = detect_brute_force(events)

    assert len(alerts) == 0

def test_empty_events():

    alerts = detect_brute_force([])

    assert len(alerts) == 0

def test_exactly_five_failures():

    events = []

    start = datetime(2026, 12, 30, 10, 0, 0)

    for i in range(5):
        events.append({
            "timestamp": start + timedelta(seconds=i * 20),
            "ip": "192.168.1.70",
            "username": "admin",
            "status": "FAILED"
        })

    alerts = detect_brute_force(events)

    assert len(alerts) == 1
    assert alerts[0]["failures"] == 5

def test_failures_outside_window():

    events = []

    start = datetime(2026, 12, 30, 10, 0, 0)

    for i in range(5):
        events.append({
            "timestamp": start + timedelta(minutes=i),
            "ip": "192.168.1.80",
            "username": "admin",
            "status": "FAILED"
        })

    alerts = detect_brute_force(events)

    assert len(alerts) == 0

def test_different_usernames_not_combined():

    events = []

    start = datetime(2026, 12, 30, 10, 0, 0)

    for i in range(3):
        events.append({
            "timestamp": start + timedelta(seconds=i * 10),
            "ip": "192.168.1.90",
            "username": "admin",
            "status": "FAILED"
        })

    for i in range(2):
        events.append({
            "timestamp": start + timedelta(seconds=i * 10),
            "ip": "192.168.1.90",
            "username": "root",
            "status": "FAILED"
        })

    alerts = detect_brute_force(events)

    assert len(alerts) == 0

def test_mixed_login_attempts():

    events = []

    start = datetime(2026, 12, 30, 10, 0, 0)

    for i in range(5):
        events.append({
            "timestamp": start + timedelta(seconds=i * 20),
            "ip": "192.168.1.100",
            "username": "admin",
            "status": "FAILED" if i != 2 else "SUCCESS"
        })

    alerts = detect_brute_force(events)

    assert len(alerts) == 0

def test_unsorted_events():

    start = datetime(2026, 12, 30, 10, 0, 0)

    events = []

    for i in [4, 1, 3, 0, 2]:
        events.append({
            "timestamp": start + timedelta(seconds=i * 20),
            "ip": "192.168.1.110",
            "username": "admin",
            "status": "FAILED"
        })

    alerts = detect_brute_force(events)

    assert len(alerts) == 1

def test_multiple_brute_force_sources():

    events = []

    start = datetime(2026, 12, 30, 10, 0, 0)

    for ip in ["192.168.1.120", "192.168.1.130"]:

        for i in range(5):
            events.append({
                "timestamp": start + timedelta(seconds=i * 20),
                "ip": ip,
                "username": "admin",
                "status": "FAILED"
            })

    alerts = detect_brute_force(events)

    assert len(alerts) == 2
