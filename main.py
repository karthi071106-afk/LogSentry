from src.parser import read_logs
from src.detector import count_failures, detect_brute_force
from src.config import LOG_FILE, TOP_IP_LIMIT


def main():

    print("\n================================")
    print("          LOGSENTRY")
    print("   Brute-force Login Detector")
    print("================================")

    events = read_logs(LOG_FILE)

    print(f"\nTotal log events: {len(events)}")

    ip_counts, user_counts = count_failures(events)

    print("\n========== FAILED LOGIN COUNTS ==========")

    for ip, count in ip_counts.most_common(TOP_IP_LIMIT):
        print(f"{ip}: {count}")

    alerts = detect_brute_force(events)

    print("\n========== SECURITY REPORT ==========")

    print(f"Total attacks detected: {len(alerts)}")

    if alerts:

        for index, alert in enumerate(alerts, start=1):

            print("\n--------------------------------")
            print(f"ALERT ID: {index}")
            print("SEVERITY: HIGH")
            print("TYPE: BRUTE-FORCE ATTACK")
            print("--------------------------------")

            print(f"IP Address: {alert['ip']}")
            print(f"Username: {alert['username']}")
            print(f"Failed Attempts: {alert['failures']}")
            print(f"Start Time: {alert['start_time']}")
            print(f"End Time: {alert['end_time']}")

    else:

        print("No suspicious activity detected.")

    print("\n========== SCAN COMPLETE ==========")


if __name__ == "__main__":
    main()
