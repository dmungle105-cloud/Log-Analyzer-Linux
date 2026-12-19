import json
import os
import platform
import re
import subprocess
import time
from datetime import datetime

# Configuration settings
MAX_FAILED_ATTEMPTS = 3
TIME_LIMIT = 120  # seconds
OUTPUT_FILE = "alerts.json"

# Regex patterns to find SSH and sudo events
failed_login_regex = r"sshd\[\d+\]:\s+Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+)"
success_login_regex = r"sshd\[\d+\]:\s+Accepted (\S+) for (\S+) from (\d+\.\d+\.\d+\.\d+)"
sudo_regex = r"sudo:\s+(\S+)\s*:.*COMMAND=(.+)$"

# Dictionary to store failed login timestamps for each IP
# Example: {"192.168.1.5": [1700000100.5, 1700000105.2]}
failed_ips = {}


def save_alert(level, title, ip_address, message):
    alert_data = {
        "time": str(datetime.now()),
        "level": level,
        "title": title,
        "ip": ip_address,
        "message": message
    }

    print(f"\n[ALERT - {level}] {title} | IP: {ip_address} | {message}")

    # Save the alert to a file
    with open(OUTPUT_FILE, "a") as file:
        file.write(json.dumps(alert_data) + "\n")


def check_log_line(line):
    current_time = time.time()

    # 1. Check if someone failed an SSH login
    failed = re.search(failed_login_regex, line)
    if failed:
        username = failed.group(1)
        ip = failed.group(2)

        if ip not in failed_ips:
            failed_ips[ip] = []

        # Remove old attempts older than 2 minutes (120 seconds)
        recent_attempts = []
        for t in failed_ips[ip]:
            if current_time - t <= TIME_LIMIT:
                recent_attempts.append(t)

        recent_attempts.append(current_time)
        failed_ips[ip] = recent_attempts

        count = len(failed_ips[ip])
        print(f"[-] Failed login for '{username}' from {ip} (Attempt {count}/{MAX_FAILED_ATTEMPTS})")

        if count == MAX_FAILED_ATTEMPTS:
            save_alert("HIGH", "Brute-Force Attack", ip, f"{count} failed logins in {TIME_LIMIT} seconds")
        return

    # 2. Check if someone logged in successfully
    success = re.search(success_login_regex, line)
    if success:
        method = success.group(1)
        username = success.group(2)
        ip = success.group(3)
        print(f"[+] Login success for '{username}' from {ip} using {method}")

        # Check if this IP had failed multiple times before succeeding
        if ip in failed_ips and len(failed_ips[ip]) >= MAX_FAILED_ATTEMPTS:
            save_alert("CRITICAL", "Account Compromised", ip, f"Logged into '{username}' after brute-force attempts!")
        elif username == "root":
            save_alert("HIGH", "Root Login", ip, "Direct root SSH login detected")
        return

    # 3. Check if someone used sudo
    sudo_used = re.search(sudo_regex, line)
    if sudo_used:
        username = sudo_used.group(1)
        command = sudo_used.group(2).strip()
        print(f"[*] Sudo command by '{username}': {command}")


def read_from_journalctl():
    print("Starting live monitoring using journalctl...")
    process = subprocess.Popen(
        ["journalctl", "-f", "-n", "0", "_COMM=sshd", "+", "_COMM=sudo"],
        stdout=subprocess.PIPE,
        text=True
    )

    for line in process.stdout:
        if line.strip() != "":
            check_log_line(line.strip())


def read_from_file(filepath):
    print(f"Starting live monitoring on {filepath}...")
    with open(filepath, "r") as file:
        # Go to the end of the file so we only read new logs
        file.seek(0, os.SEEK_END)
        while True:
            line = file.readline()
            if not line:
                time.sleep(0.5)
                continue
            check_log_line(line.strip())


def main():
    # Make sure we are running on Linux
    if platform.system() != "Linux":
        print("Error: This script only works on Linux (Ubuntu, Kali, Debian, etc.).")
        return

    # Check if user ran the script with sudo
    if os.geteuid() != 0:
        print("Warning: Please run with 'sudo' so the script can read system logs.")

    try:
        if os.path.exists("/var/log/auth.log") and os.path.getsize("/var/log/auth.log") > 0:
            read_from_file("/var/log/auth.log")
        else:
            read_from_journalctl()
    except KeyboardInterrupt:
        print("\nMonitoring stopped by user.")


if __name__ == "__main__":
    main()
