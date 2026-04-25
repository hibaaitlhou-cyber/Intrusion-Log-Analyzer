# Log Analyzer for Intrusion Detection

A professional, regex-based Python tool for analyzing web server logs and detecting potential security threats such as brute-force attacks, sensitive endpoint access, and high-frequency scanning.

## Features

- **Regex-based Parsing:** Parses standard Apache/Nginx combined log formats.
- **Brute-Force Detection:** Detects multiple failed login attempts from a single IP within a configurable time window.
- **Sensitive Endpoint Monitoring:** Alerts on access to restricted paths (e.g., `/admin`, `/.env`).
- **High-Frequency Detection:** Identifies potential DoS or scanning behavior.
- **Blacklisted IP Check:** Flags requests originating from known malicious IPs.
- **Export Capabilities:** Exports generated alerts to JSON or CSV formats.
- **Statistics Summary:** Provides a summary of the most targeted endpoints and top requesting IPs.

## Project Structure

```
log-analyzer/
│
├── main.py        # Entry point and CLI interface
├── parser.py      # Regex log parsing logic
├── detector.py    # Intrusion detection rules and state management
├── utils.py       # Helper functions (exporting data)
├── README.md      # Project documentation
└── logs/          
    └── sample.log # Sample log file for testing
```

## Requirements

- Python 3.7+
- No external dependencies (uses only standard library)

## Usage

Run the tool using the command line:

```bash
python main.py --file logs/sample.log
```

### Advanced Options

```bash
usage: main.py [-h] -f FILE [--json FILE] [--csv FILE]
               [--bf-threshold BF_THRESHOLD] [--time-window TIME_WINDOW]
               [--freq-threshold FREQ_THRESHOLD]

Log Analyzer for Intrusion Detection

optional arguments:
  -h, --help            show this help message and exit
  -f FILE, --file FILE  Path to the log file to analyze
  --json FILE           Export report to JSON file
  --csv FILE            Export alerts to CSV file
  --bf-threshold BF_THRESHOLD
                        Brute-force attempt threshold (default: 5)
  --time-window TIME_WINDOW
                        Time window for brute-force in minutes (default: 2)
  --freq-threshold FREQ_THRESHOLD
                        High request frequency threshold (default: 100)
```

### Example: Custom Thresholds and Export

```bash
python main.py --file logs/sample.log --bf-threshold 3 --time-window 5 --json report.json --csv alerts.csv
```

## Detection Rules Explained

1. **Brute Force:** Tracks 401 Unauthorized responses to the `/login` endpoint. If an IP exceeds the threshold within the time window, a High severity alert is generated.
2. **Sensitive Access:** Checks the requested path against a predefined set of sensitive endpoints. Generates a Medium severity alert.
3. **High Frequency:** Tracks the total number of requests per IP. If it exceeds the threshold, it flags potential scanning/DoS.
4. **Blacklisted IPs:** Immediately flags any request from hardcoded known malicious IPs with a High severity alert.
