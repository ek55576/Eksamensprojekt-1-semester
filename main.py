from pathlib import Path
import sqlite3
from tabulate import tabulate

from functions import detect_log_format, classify_linux_log_eventtype, classify_b2b_log_eventtype, parse_linux_line, parse_b2b_line


project = Path.cwd()

file_path = input("Angiv stien til logilen: ")
log_file = project / file_path

output_folder = project / "output"

output_folder.mkdir(exist_ok=True)

database_file = output_folder / "database.db"

try:
   with open(log_file, "r", encoding="utf-8") as file:
        stripped_text_file = file.read().strip()
        log_lines = stripped_text_file.splitlines()

except FileNotFoundError:
    print("Fejl: Filen blev ikke fundet")
    exit()


logformat = detect_log_format(log_lines)
print()
print("Logfilens logformat:", logformat)
print("Antal registrerede loglinjer:", len(log_lines))
print()
print("logfilens sikkerhedshændelser:") # De sikkerhedshændelser som var kravet at dokumentere i opgaven

counts = {}                                        # tom tælle-dictionary

for log_line in log_lines:
    if logformat == "Linux-serverlog":
        event = classify_linux_log_eventtype(log_line)
    elif logformat == "B2B-API-log":
        event = classify_b2b_log_eventtype(log_line)
    else:
        event = None

    if event:                                      
        if event not in counts:
            counts[event] = 0                      
        counts[event] = counts[event] + 1          

# Vis overblikket
for event_type, count in counts.items():
    print(event_type, count)


connection = sqlite3.connect(database_file) #der oprettes forbindelse til data basen

connection.execute("""
    CREATE TABLE IF NOT EXISTS security_events (
        event_id INTEGER PRIMARY KEY,
        timestamp TEXT,
        logformat TEXT,
        event_type TEXT
    )
""")






