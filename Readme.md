# Automated Linux Auth Log Analyzer

A lightweight, real-time Python security monitoring tool that watches Linux authentication logs (`journalctl` or `/var/log/auth.log`) to detect SSH brute-force attacks, suspicious root logins, and `sudo` privilege escalation events.

## Features
* **Real-Time Log Streaming:** Automatically tails `/var/log/auth.log` or streams live events directly from `systemd-journald` (`journalctl -f`).
* **Brute-Force Detection:** Tracks failed SSH login attempts per IP address within a 2-minute sliding time window and flags repeated failures.
* **Compromise Correlation:** Raises a `CRITICAL` alert if an IP address successfully logs in after triggering a brute-force threshold.
* **Privilege Escalation Auditing:** Logs `sudo` command executions and flags direct `root` SSH logins.
* **JSON Alert Logging:** Saves all security alerts in structured JSON format (`alerts.json`) for easy review or SIEM ingestion.
* **Zero External Dependencies:** Built entirely with Python's standard library (`re`, `json`, `os`, `subprocess`, `platform`, `time`, `datetime`).

---

## Project Structure
```text
├── Log analyzer.py    # Main real-time log monitoring script
├── alerts.json        # Auto-generated file storing triggered security alerts
└── README.md          # Project documentation
```

---

## Prerequisites
* **Operating System:** Linux (Kali Linux, Ubuntu, Debian, or WSL2)
* **Python Version:** Python 3.6 or higher
* **Permissions:** `sudo` / root privileges (required to read system authentication logs)

---

## How to Run

1. **Clone or download the project** into your Linux environment:
   ```bash
   git clone https://github.com
   cd linux-log-analyzer
   ```

2. **Start the real-time analyzer** with `sudo`:
   ```bash
   sudo python3 "Log analyzer.py"
   ```

3. **Stop monitoring** anytime by pressing `Ctrl + C`.

---

## How to Test It Live
To verify the detection rules on your machine:

1. Start the SSH service and run the analyzer in **Terminal 1**:
   ```bash
   sudo systemctl start ssh
   sudo python3 "Log analyzer.py"
   ```

2. Open **Terminal 2** and simulate 3 failed login attempts:
   ```bash
   ssh testuser@localhost
   ```
   *(Enter an incorrect password 3 times within 2 minutes.)*

3. **Terminal 1** will immediately trigger an alert and append it to `alerts.json`:
   ```text
   [-] Failed login for 'testuser' from 127.0.0.1 (Attempt 1/3)
   [-] Failed login for 'testuser' from 127.0.0.1 (Attempt 2/3)
   [-] Failed login for 'testuser' from 127.0.0.1 (Attempt 3/3)

   [ALERT - HIGH] Brute-Force Attack | IP: 127.0.0.1 | 3 failed logins in 120 seconds
   ```

---

## Sample Alert Output (`alerts.json`)
```json
{
    "time": "2026-12-19 19:30:15.482910",
    "level": "HIGH",
    "title": "Brute-Force Attack",
    "ip": "127.0.0.1",
    "message": "3 failed logins in 120 seconds"
}
```

---

## Configuration
You can adjust the detection thresholds at the top of `Log analyzer.py`:
* `MAX_FAILED_ATTEMPTS = 3` — Number of failed logins required to trigger an alert.
* `TIME_LIMIT = 120` — Time window (in seconds) in which failed attempts are counted.
* `OUTPUT_FILE = "alerts.json"` — File path where alerts are saved.

---

## Future Improvements
* Automated firewall blocking (`ufw` / `iptables`) for `CRITICAL` alerts.
* IP reputation enrichment using the AbuseIPDB API.
* Real-time webhook notifications to Discord or Telegram.
