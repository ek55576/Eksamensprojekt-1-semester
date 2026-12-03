from pathlib import Path
import sqlite3
from tabulate import tabulate

from functions import detect_log_format, classify_linux_log_eventtype, classify_b2b_log_eventtype, parse_linux_line, parse_b2b_line


project = Path.cwd()

file_path = input("Angiv stien til logfilen: ")
log_file = project / file_path
output_folder = project / "output"
output_folder.mkdir(exist_ok=True)
database_file = output_folder / "database.db"


try:
    with open(log_file, "r", encoding="utf-8") as file:
        log_lines = file.read().strip().splitlines()
except FileNotFoundError:
    print("Fejl: Filen blev ikke fundet")
    exit()


logformat = detect_log_format(log_lines)
print()
print("Logfilens logformat:", logformat)
print("Antal registrerede loglinjer:", len(log_lines))
print()

if logformat == "UNKNOWN LOGFORMAT":
    print("Logformatet kunne ikke genkendes.")
    exit()


# Forbind til databasen, opret 
connection = sqlite3.connect(":memory:")
connection.execute("""
    CREATE TABLE IF NOT EXISTS security_events (
        event_id INTEGER PRIMARY KEY,
        timestamp TEXT,
        logformat TEXT,
        event_type TEXT
    )
""")

for log_line in log_lines:
    if logformat == "LINUX-SERVER-log":
        data = parse_linux_line(log_line)
        event = classify_linux_log_eventtype(log_line)
    elif logformat == "B2B-API-log":
        data = parse_b2b_line(log_line)
        event = classify_b2b_log_eventtype(log_line)
    else:
        data = {}
        event = None

    if event:
        connection.execute(
            "INSERT INTO security_events (timestamp, logformat, event_type) VALUES (?, ?, ?)",
            (data.get("timestamp"), logformat, event)
        )

connection.commit()


# Henter rækkerne fra databasen
rows = connection.execute("SELECT timestamp, logformat, event_type FROM security_events").fetchall()

counts = {}
for row in rows:
    event_type = row[2]
    if event_type not in counts:
        counts[event_type] = 0
    counts[event_type] = counts[event_type] + 1

print()
print("Sikkerhedsoverblik (antal pr.type):")
for event_type, count in counts.items():
    print(event_type, count)
print("")

print("Strukturerede sikkerhedshændelser gemt i databasen:")
table_text = tabulate(
    rows,
    headers=["Timestamp", "Logformat", "Event type"],
    tablefmt="grid"
)
print(table_text)

connection.close()  