from collections import Counter, defaultdict, deque
from datetime import timedelta
from src.config import FAILED_LOGIN_THRESHOLD, TIME_WINDOW_MINUTES

def count_failures(events):

    ip_counts = Counter()
    user_counts = Counter()

    for event in events:

        if event["status"] == "FAILED":

            ip = event["ip"]
            username = event["username"]

            ip_counts[ip] += 1

            user_counts[(ip, username)] += 1

    return ip_counts, user_counts

def detect_brute_force(
    events,
    threshold=FAILED_LOGIN_THRESHOLD,
    window_minutes=TIME_WINDOW_MINUTES
):

    failed_events = defaultdict(list)

    # 1. Group failed events by IP and username
    for event in events:

        if event["status"] == "FAILED":

            key = (event["ip"], event["username"])

            failed_events[key].append(event["timestamp"])

    alerts = []

    # 2. Check each IP and username
    for (ip, username), timestamps in failed_events.items():

        timestamps.sort()

        window = deque()

        # 3. Apply sliding time window
        for current_time in timestamps:

            window.append(current_time)

            # Remove timestamps outside the time window
            while current_time - window[0] > timedelta(minutes=window_minutes):
                window.popleft()

            # 4. Check the failure threshold
            if len(window) >= threshold:

                alerts.append({
                    "ip": ip,
                    "username": username,
                    "failures": len(window),
                    "start_time": window[0],
                    "end_time": current_time
                })

                break

    return alerts
