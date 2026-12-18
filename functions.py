import re

#Regex til at genkende logformat
b2b_api_log_patteren = re.compile(r"^\w+=[^|]+\|\w+=[^|]+\|\w+=[^|]+\|\w+=[^|]+\|\w+=[^|]+\|\w+=[^|]+\|\w+")
linux_server_patteren = re.compile(r"^[A-Z]{1}[a-z]{2}\s[0-9]{2}\s[0-9]{2}\:[0-9]{2}\:[0-9]{2}\s\S+\s\S+(\[[0-9]+\])?\:\s.+$")

#Regex til at genkende Linux-sikkerhedshændelserne:
failed_ssh_login_pattern = re.compile(r"Failed password for .+ from .+ port \d+ ssh2")
invalid_user_pattern = re.compile(r"Invalid user")
sudo_auth_failure_pattern = re.compile(r"\(sudo:auth\): authentication failure; user=(\w+)")


def detect_log_format(log_lines: list) -> str:
    """Undersøger logfilens linjer og returnerer logformatet (B2B, Linux eller ukendt)."""
    for log_line in log_lines:
        match_api = b2b_api_log_patteren.search(log_line)
        match_linux = linux_server_patteren.search(log_line)
        
        if match_api:
            return ("B2B-API-log")
        
        if match_linux:
            return ("LINUX-SERVER-log")
        
    return ("UNKNOWN LOGFORMAT") 

def parse_linux_line(log_line: str) -> dict:
    """Parser en Linux-loglinje til en dictionary."""
    dele = log_line.split()
    data = {}
    if len(dele) >= 3:
        data["timestamp"] = dele[0] + " " + dele[1] + " " + dele[2]   # Fx "Oct 21 08:15:11"
    return data

def parse_b2b_line(log_line: str) -> dict: 
    """Parser en b2b_api loglinje til en dictionary"""
    parsed_log_line = {}
    for part in log_line.strip().split("|"):
        if part.startswith("result="):
            parsed_log_line["result"] = part.split("=", 1)[1]
        if part.startswith("auth_status="):
            parsed_log_line["auth_status"] = part.split("=", 1)[1]
        if part.startswith("timestamp="):                      
            parsed_log_line["timestamp"] = part.split("=", 1)[1]
    return parsed_log_line


def classify_linux_log_eventtype(log_line: str) -> str | None:
    """Søger efter specifikke hændelsestyper i en Linux-loglinje og returnerer den, eller None."""

    match_failed_ssh = failed_ssh_login_pattern.search(log_line)
    match_invalid_user = invalid_user_pattern.search(log_line)
    match_sudo = sudo_auth_failure_pattern.search(log_line)

    if match_failed_ssh:
        return "Failed ssh login:"

    if match_invalid_user:
        return "Unknown user login attempt:"

    if match_sudo:
        return "Failed sudo authentication:"

    return None 

def classify_b2b_log_eventtype(log_line: str) -> str | None:
    """Finder sikkerhedshændelsen i en B2B-loglinje, eller None."""
    data = parse_b2b_line(log_line)
    result = data.get("result")
    if result == "AUTHENTICATION_FAILED":
        return "AUTHENTICATION_FAILED:"
    if result == "AUTHORIZATION_FAILED":
        return "AUTHORIZATION_FAILED:"
    if result == "RATE_LIMIT_EXCEEDED":
        return "RATE_LIMIT_EXCEEDED:"
    return None