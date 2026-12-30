from datetime import datetime


def parse_log_line(line):

    parts = line.strip().split(",")

    if len(parts) != 4:
        return None

    try:
        timestamp = datetime.strptime(
            parts[0], "%Y-%m-%d %H:%M:%S"
        )
    except ValueError:
        return None

    return {
        "timestamp": timestamp,
        "ip": parts[1],
        "username": parts[2],
        "status": parts[3].upper()
    }


def read_logs(file_path):

    events = []

    with open(file_path, "r", encoding="utf-8") as file:

        for line in file:

            if not line.strip():
                continue

            event = parse_log_line(line)

            if event is not None:
                events.append(event)

    return events
